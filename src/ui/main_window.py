from __future__ import annotations

import ctypes
import hashlib
import os
import secrets
import subprocess
import sys
from pathlib import Path
from html import escape

from PySide6.QtCore import (
    QByteArray, QEvent, QMimeData, QObject, QRunnable, QSettings, Qt, QThreadPool, QTimer, Signal,
)
from PySide6.QtGui import QAction, QFontDatabase, QIcon, QKeySequence
from PySide6.QtWidgets import (
    QApplication, QDialog, QFileDialog, QInputDialog,
    QListWidgetItem, QMainWindow, QMessageBox,
    QPushButton, QStackedWidget, QTreeWidget, QTreeWidgetItem, QWidget,
)

from crypto import AuthenticationFailed, CryptoError
from session import Inactivity, SessionUnlock
from ui.dialogs import ChangePasswordDialog, CreateVaultDialog, EntryDialog, GeneratorDialog, SecurityDialog
from vault import Entry, Vault
from windows_security import WindowsSecurityError, protect_account_key, protect_window

from ui.theme import STYLE
from ui.workflows import VaultWorkflows
from browser_bridge import BrowserServer, socket_name

CLIPBOARD_MARKER = "application/x-mastercrypt-copy"


class JobSignals(QObject):
    finished = Signal(object, object)


class Job(QRunnable):
    def __init__(self, function):
        super().__init__()
        self.function = function
        self.signals = JobSignals()

    def run(self):
        result, error = None, None
        try:
            result = self.function()
        except Exception as exc:
            error = exc
            # Tracebacks can retain the password-bearing function frame.
            error.__traceback__ = None
            error.__cause__ = None
            error.__context__ = None
        finally:
            self.function = None
        self.signals.finished.emit(result, error)


def button(text, callback, *, primary=False):
    widget = QPushButton(text)
    if primary:
        widget.setObjectName("primary")
    widget.clicked.connect(callback)
    return widget


def navigation_icon(name):
    path = str(Path(__file__).parent / "icons" / f"{name}.svg")
    icon = QIcon(path)
    icon.addFile(path, mode=QIcon.Mode.Selected)
    return icon


class FolderTree(QTreeWidget):
    """Open folders on label clicks while preserving native arrow toggling."""

    def mousePressEvent(self, event):
        item = self.itemAt(event.position().toPoint())
        label_clicked = item is not None and event.position().x() >= self.visualItemRect(item).left()
        super().mousePressEvent(event)
        if label_clicked and item.childCount():
            item.setExpanded(True)


class MainWindow(VaultWorkflows, QMainWindow):
    def __init__(self, *, preferences=None, register_events=True):
        super().__init__()
        self.setWindowTitle("MasterCrypt")
        self.resize(1080, 720)
        self.setMinimumSize(820, 560)
        self.vault: Vault | None = None
        self.session = SessionUnlock()
        self._session_authenticated = False
        self.preferences = preferences if preferences is not None else QSettings("MasterCrypt", "MasterCrypt")
        last_vault = self.preferences.value("last_vault", "", type=str)
        self.path = Path(last_vault) if last_vault and Path(last_vault).is_file() else None
        minutes = self.preferences.value("lock_minutes", 2, type=int)
        self.idle = Inactivity(minutes if minutes in (1, 2, 5, 10, 15) else 2)
        self.epoch = 0
        self.jobs = set()
        self.dialogs = set()
        self.clipboard_value = None
        self.capture_enabled = self.preferences.value("capture_enabled", True, type=bool)
        self.capture_supported = False
        self.browser_prompt_pending = False
        self._browser_last_contact = None
        self._browser_badge_view = None
        self.busy = False
        self.stack = QStackedWidget()
        self.setCentralWidget(self.stack)
        self._build_locked()
        self._build_vault()
        self.browser_server = BrowserServer(self, self._browser_request)
        if register_events and self.preferences.value("browser_enabled", False, type=bool):
            self.browser_server.listen(socket_name())
        self._shortcuts()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.check_timeout)
        self.timer.start(1000)
        self.backup_timer = QTimer(self)
        self.backup_timer.timeout.connect(self._automatic_backup)
        self.backup_timer.start(60_000)
        self.clipboard_timer = QTimer(self)
        self.clipboard_timer.setSingleShot(True)
        self.clipboard_timer.timeout.connect(self.clear_clipboard)
        QApplication.instance().installEventFilter(self)
        if register_events:
            self._register_windows_events()
        self._show_locked()

    def _build_locked(self):
        from ui.layouts import build_locked
        build_locked(self, button)

    def _build_vault(self):
        from ui.layouts import build_vault
        build_vault(self, FolderTree, navigation_icon)

    def _update_group_actions(self):
        enabled = self._selected_group() is not None and not self.busy
        for action in (self.rename_group_action, self.delete_group_action):
            action.setEnabled(enabled)

    def _group_context_menu(self, position):
        item = self.navigation.itemAt(position)
        if item is not None:
            self.navigation.setCurrentItem(item)
        self._update_group_actions()
        self.group_menu.popup(self.navigation.viewport().mapToGlobal(position))

    def open_generator(self):
        if not self.vault or self.busy:
            return
        dialog = GeneratorDialog(self, copy_password=self._copy_value, standalone=True)
        self._dialog(dialog)
        dialog.clear_sensitive()
        dialog.deleteLater()

    def _shortcuts(self):
        for sequence, callback in (("Ctrl+F", self.search.setFocus), ("Ctrl+N", self.add_entry),
                                   ("Ctrl+L", self.lock_vault)):
            action = QAction(self)
            action.setShortcut(QKeySequence(sequence))
            action.triggered.connect(callback)
            self.addAction(action)

    def _run(self, function, success):
        if self.busy:
            return
        self.busy = True
        self.locked_page.setEnabled(False)
        self.vault_page.setEnabled(False)
        self.statusBar().showMessage("Working…")
        epoch = self.epoch
        job = Job(function)
        self.jobs.add(job)

        def finished(result, error):
            self.jobs.discard(job)
            self.busy = False
            self.locked_page.setEnabled(True)
            self.vault_page.setEnabled(True)
            self.statusBar().clearMessage()
            if epoch != self.epoch:
                if isinstance(result, Vault):
                    result.lock()
                elif isinstance(result, SessionUnlock):
                    result.clear()
                elif isinstance(result, tuple) and isinstance(result[0], SessionUnlock):
                    result[0].clear()
                elif isinstance(result, tuple) and isinstance(result[0], Vault):
                    result[0].lock()
                    if len(result) > 1 and isinstance(result[1], SessionUnlock):
                        result[1].clear()
                return
            if error:
                self._show_locked() if self.vault is None else None
                self.error(error)
            else:
                success(result)

        job.signals.finished.connect(finished)
        QThreadPool.globalInstance().start(job)

    def error(self, error):
        if isinstance(error, AuthenticationFailed):
            message = "Could not authenticate. Check your password or try a verified backup."
        else:
            message = str(error)
        dialog = QMessageBox(self)
        dialog.setIcon(QMessageBox.Icon.Warning)
        dialog.setWindowTitle("MasterCrypt")
        dialog.setTextFormat(Qt.TextFormat.PlainText)
        dialog.setText(message)
        self._dialog(dialog)
        dialog.deleteLater()

    def _dialog(self, dialog):
        self.dialogs.add(dialog)
        try:
            return dialog.exec() == QDialog.DialogCode.Accepted
        finally:
            self.dialogs.discard(dialog)

    def create_vault(self):
        if self.busy:
            return
        name, _ = QFileDialog.getSaveFileName(self, "Create vault", "My vault.mcvault",
                                            "MasterCrypt vault (*.mcvault)")
        if not name:
            return
        path = Path(name)
        if path.exists():
            self.error(ValueError("Choose a new filename; existing vaults are never overwritten."))
            return
        dialog = CreateVaultDialog(self)
        if self._dialog(dialog):
            password = dialog.password.text()
            pin = dialog.pin.text()
            self._switch_path(path)

            def create():
                vault = Vault.create(path, password)
                session = SessionUnlock()
                if pin:
                    session.configure(vault.session_key(), pin=pin, hello=False)
                return vault, session

            def created(result):
                vault, session = result
                self.session = session
                self.preferences.setValue("lock_minutes", 2)
                self.preferences.sync()
                self.idle.set_minutes(2)
                self._opened(vault)

            self._run(create, created)
        dialog.clear_sensitive()
        dialog.deleteLater()

    def open_vault(self):
        if self.busy:
            return
        name, _ = QFileDialog.getOpenFileName(self, "Open vault or encrypted backup", "",
                                            "MasterCrypt vault (*.mcvault);;All files (*)")
        if name:
            self._switch_path(Path(name))
            self._show_locked()
            self.unlock_password.setFocus()

    def _switch_path(self, path):
        self.lock_vault(full=True, suspend_hello=False)
        self.path = path

    def _hello_setting(self):
        normalized = os.path.normcase(str(self.path.resolve()))
        return "windows_hello/" + hashlib.sha256(os.fsencode(normalized)).hexdigest()

    def _saved_hello(self):
        if self.path is None:
            return b""
        value = self.preferences.value(self._hello_setting() + "/key")
        return bytes(value) if isinstance(value, QByteArray) else b""

    def _available_saved_hello(self):
        return self._saved_hello() and not self.preferences.value(
            self._hello_setting() + "/suspended", False, type=bool)

    def unlock_master(self):
        if self.path is None or self.busy:
            return
        password = self.unlock_password.text()
        self.unlock_password.clear()
        if password:
            path = self.path

            def opened(vault):
                self.preferences.remove(self._hello_setting() + "/suspended")
                self._opened(vault)

            self._run(lambda: Vault.open(path, password), opened)

    def unlock_pin(self):
        if self.path is None or self.busy:
            return
        if not self._session_authenticated or not self.session.pin_enabled:
            self.error(ValueError("Unlock with your master password first."))
            return
        pin = self.unlock_pin_field.text()
        self.unlock_pin_field.clear()
        self._run(lambda: Vault.open_with_key(self.path, self.session.unlock_pin(pin)), self._opened)

    def unlock_hello(self):
        if self.path is None or self.busy:
            return
        window_id, path = int(self.winId()), self.path
        saved = self._saved_hello() if self._available_saved_hello() else b""
        session = self.session

        def unlock():
            if saved:
                if not session.hello.verify(window_id):
                    raise WindowsSecurityError("Windows verification did not succeed.")
                key = protect_account_key(saved, decrypt=True)
            else:
                key = session.unlock_hello(window_id)
            return Vault.open_with_key(path, key)

        self._run(unlock, self._opened)

    def _opened(self, vault):
        self.vault = vault
        self._session_authenticated = True
        self.path = vault.path
        self.preferences.setValue("last_vault", str(vault.path.resolve()))
        self.idle.touch()
        self.setWindowTitle(f"MasterCrypt — {self.path.name}")
        self.vault_name.setText(self.path.stem)
        self.vault_name.setToolTip(f"<qt>{escape(self.path.name)}</qt>")
        self.lock_control.setToolTip(f"Lock vault · Ctrl+L · Auto-lock after {self.idle.seconds // 60} min idle")
        self.search.clear()
        self.refresh_navigation()
        self.stack.setCurrentWidget(self.vault_page)
        self._refresh_browser_status()
        self.statusBar().showMessage("Unlocked · changes save when confirmed", 5000)

    def _show_locked(self):
        self.stack.setCurrentWidget(self.locked_page)
        self.setWindowTitle("MasterCrypt — Locked")
        self.lock_label.setText(self.path.name if self.path else "")
        self.lock_label.setVisible(self.path is not None)
        self.lock_heading.setText("Unlock vault" if self.path else "MasterCrypt")
        self.create_vault_button.setVisible(self.path is None)
        self.open_vault_button.setVisible(self.path is None)
        self.other_vaults_button.setVisible(self.path is not None)
        self.unlock_password.setVisible(self.path is not None)
        self.unlock_button.setVisible(self.path is not None)
        self.unlock_pin_field.setVisible(self.path is not None and self._session_authenticated
                                         and self.session.pin_enabled)
        self.pin_button.setVisible(self.path is not None and self._session_authenticated
                                   and self.session.pin_enabled)
        self.hello_button.setVisible(self.path is not None and
                                     bool(self.session.hello_enabled or self._available_saved_hello()))
        if self.path:
            self.unlock_password.setFocus()
        self._refresh_browser_status()

    def lock_vault(self, checked=False, *, full=False, suspend_hello=True):
        self.epoch += 1
        for menu in (self.group_menu, self.entry_menu, self.other_vaults_menu, self.tools_menu,
                     self.vault_menu):
            menu.close()
        for dialog in list(self.dialogs):
            dialog.reject()
            for child in dialog.findChildren(QDialog):
                child.reject()
            if hasattr(dialog, "clear_sensitive"):
                dialog.clear_sensitive()
        self.clear_clipboard()
        self.unlock_password.clear()
        self.unlock_pin_field.clear()
        self._clear_details()
        if self.vault:
            self.vault.lock()
            self.vault = None
        self.navigation.clear()
        self.folder_items = {}
        self.entry_list.clear()
        self.search.clear()
        self.vault_name.setText("")
        self.list_heading.setText("All Items")
        self.list_summary.clear()
        if full:
            self._session_authenticated = False
            self.session.clear()
            if suspend_hello and self._saved_hello():
                self.preferences.setValue(self._hello_setting() + "/suspended", True)
                self.preferences.sync()
        self._show_locked()
        self.backup_status.clear()
        self._refresh_browser_status()
        self.statusBar().showMessage("Fully locked" if full else "Locked", 4000)

    def check_timeout(self):
        if self.vault and self.idle.expired():
            self.lock_vault()
        self._refresh_browser_status()

    def eventFilter(self, watched, event):
        if (event.type() == QEvent.Type.Show and isinstance(watched, QWidget)
                and watched.isWindow() and (watched is self or self.isAncestorOf(watched))):
            supported = protect_window(int(watched.winId()), self.capture_enabled)
            if watched is self:
                self.capture_supported = supported
                self.capture_status.setText("Capture protection on" if supported and self.capture_enabled
                                            else "Capture protection off" if not self.capture_enabled
                                            else "Capture protection unavailable")
        if self.vault and event.type() in (QEvent.Type.KeyPress, QEvent.Type.MouseButtonPress,
                                          QEvent.Type.MouseMove, QEvent.Type.Wheel,
                                          QEvent.Type.ApplicationActivate):
            if self.idle.expired():
                self.lock_vault()
                return True
            self.idle.touch()
        return super().eventFilter(watched, event)

    def refresh_navigation(self):
        if not self.vault:
            return
        selected = self.navigation.currentItem()
        previous = selected.data(0, Qt.ItemDataRole.UserRole) if selected else "all"
        expanded = {key for key, item in getattr(self, "folder_items", {}).items() if item.isExpanded()}
        self.navigation.blockSignals(True)
        self.navigation.clear()
        self.folder_items = {}
        choices = [("All Items", "all"), ("Favorites", "favorites"), ("Ungrouped", "ungrouped")]
        selected_item = None
        for name, value in choices:
            item = QTreeWidgetItem(self.navigation, [name])
            item.setData(0, Qt.ItemDataRole.UserRole, value)
            self.folder_items[value] = item
        for group in sorted(self.vault.groups, key=lambda group: group.name.casefold()):
            item = QTreeWidgetItem([group.name])
            item.setData(0, Qt.ItemDataRole.UserRole, group.id)
            item.setIcon(0, navigation_icon("folder"))
            self.folder_items[group.id] = item
        for group in sorted(self.vault.groups, key=lambda group: group.name.casefold()):
            item = self.folder_items[group.id]
            if group.parent_id:
                self.folder_items[group.parent_id].addChild(item)
            else:
                self.navigation.addTopLevelItem(item)
        for entry in sorted(self.vault.entries, key=lambda entry: entry.title.casefold()):
            parent = self.folder_items[entry.group_id or "ungrouped"]
            item = QTreeWidgetItem(parent, [entry.title])
            value = ("entry", entry.id)
            item.setData(0, Qt.ItemDataRole.UserRole, value)
            item.setIcon(0, navigation_icon("file"))
            if value == previous:
                selected_item = item
        for key, item in self.folder_items.items():
            item.setExpanded(key in expanded)
        self.navigation.setCurrentItem(selected_item or self.folder_items.get(previous, self.folder_items["all"]))
        self.navigation.blockSignals(False)
        self._navigate()

    def _expand_folder(self, item, column=0):
        if not isinstance(item.data(0, Qt.ItemDataRole.UserRole), tuple):
            item.setExpanded(True)

    def _navigate(self, *_):
        self.refresh_entries()
        item = self.navigation.currentItem()
        value = item.data(0, Qt.ItemDataRole.UserRole) if item else None
        if isinstance(value, tuple):
            for row in range(self.entry_list.count()):
                entry_item = self.entry_list.item(row)
                if entry_item.data(Qt.ItemDataRole.UserRole) == value[1]:
                    self.entry_list.setCurrentItem(entry_item)
                    break

    def refresh_entries(self, *_):
        if not self.vault:
            return
        current = self.entry_list.currentItem()
        selected_id = current.data(Qt.ItemDataRole.UserRole) if current else None
        navigation = self.navigation.currentItem()
        group = navigation.data(0, Qt.ItemDataRole.UserRole) if navigation else "all"
        if isinstance(group, tuple):
            entry = self.vault.get_entry(group[1])
            group = entry.group_id or "ungrouped"
        descendants = self.vault.group_descendants(group) if group not in ("all", "favorites", "ungrouped") else set()
        self.list_heading.setText(self.vault.group_path(group) if descendants else
                                  {"all": "All Items", "favorites": "Favorites", "ungrouped": "Ungrouped"}[group])
        self.list_heading.setWordWrap(True)
        self.entry_list.clear()
        self._clear_details()
        for entry in sorted(self.vault.search(self.search.text()), key=lambda entry: entry.title.casefold()):
            if group == "favorites" and not entry.favorite:
                continue
            if group == "ungrouped" and entry.group_id is not None:
                continue
            if descendants and entry.group_id not in descendants:
                continue
            suffix = " · Favorite" if entry.favorite else ""
            item = QListWidgetItem(f"{entry.title}{suffix}\n{entry.username}")
            item.setData(Qt.ItemDataRole.UserRole, entry.id)
            item.setData(Qt.ItemDataRole.UserRole + 1, (entry.title, entry.username, entry.favorite))
            self.entry_list.addItem(item)
            if entry.id == selected_id:
                self.entry_list.setCurrentItem(item)
        count = self.entry_list.count()
        self.list_summary.setText(f"{count} item{'s' if count != 1 else ''}")
        self.list_stack.setCurrentIndex(0 if count else 1)
        self.empty_label.setText("No matching credentials.\nTry another search or folder." if self.search.text() else
                                 "No credentials here yet.\nAdd a credential to get started.")

    def selected_entry(self):
        item = self.entry_list.currentItem()
        if not self.vault or not item:
            return None
        return self.vault.get_entry(item.data(Qt.ItemDataRole.UserRole))

    def _clear_details(self):
        self.details_stack.setCurrentIndex(0)
        self.detail_title.setText("Select a credential")
        self.detail_group.setText("Choose an item to view its details.")
        self.favorite_button.setIcon(navigation_icon("star"))
        for field in self.detail_fields.values():
            field.clear()
        self.detail_notes.clear()
        self.detail_times.clear()
        self.detail_times.hide()
        self.detail_fields["password"].reveal_action.setChecked(False)
        for control in self.detail_controls:
            control.setEnabled(False)

    def show_entry(self, *_):
        self._clear_details()
        entry = self.selected_entry()
        if entry is None:
            return
        self.detail_title.setText(entry.title)
        self.detail_group.setText(self.vault.group_path(entry.group_id) if entry.group_id else "Ungrouped")
        for name, field in self.detail_fields.items():
            field.setText(getattr(entry, name))
            field.setCursorPosition(0)
        self.detail_notes.setPlainText(entry.notes)
        timestamps = []
        if entry.created_at:
            timestamps.append(f"Created {entry.created_at}")
        if entry.modified_at:
            timestamps.append(f"Modified {entry.modified_at}")
        self.detail_times.setText("\n".join(timestamps))
        self.detail_times.setVisible(bool(timestamps))
        self.favorite_button.setIcon(navigation_icon("star-filled" if entry.favorite else "star"))
        self.favorite_button.setToolTip("Remove from Favorites" if entry.favorite else "Add to Favorites")
        self.details_stack.setCurrentIndex(1)
        for control in self.detail_controls:
            control.setEnabled(True)

    def _change(self, operation):
        if not self.vault or self.busy:
            return
        vault = self.vault
        previous = vault.snapshot()
        try:
            operation()
        except (ValueError, KeyError, CryptoError, OSError) as exc:
            vault.restore_snapshot(previous)
            self.error(exc)
            return
        while self.vault is vault:
            try:
                vault.save()
                break
            except (OSError, ValueError, CryptoError, subprocess.SubprocessError) as exc:
                self.statusBar().showMessage("Unsaved changes")
                self.error(exc)
                if self.vault is not vault:
                    return
                action = self._choose("Save failed", "Your changes are still in memory.",
                                      ["Retry save", "Save encrypted copy", "Discard changes"])
                if self.vault is not vault:
                    return
                if action == "Retry save":
                    continue
                if action == "Save encrypted copy":
                    name, _ = QFileDialog.getSaveFileName(self, "Save encrypted copy",
                                                         "Recovered.mcvault", "Vault (*.mcvault)")
                    if name and self.vault is vault:
                        try:
                            vault.save_copy(Path(name))
                        except (OSError, ValueError, CryptoError) as exc:
                            self.error(exc)
                            continue
                        self.statusBar().showMessage("Encrypted copy saved", 5000)
                    elif self.vault is vault:
                        continue
                if self.vault is vault:
                    vault.restore_snapshot(previous)
                    self.statusBar().showMessage("Original vault unchanged", 5000)
                return
        self.refresh_navigation()
        self.statusBar().showMessage("Saved", 3000)
        return True

    def add_entry(self):
        self._entry_form(None)

    def edit_entry(self):
        entry = self.selected_entry()
        if entry:
            self._entry_form(entry)

    def _entry_form(self, entry):
        if not self.vault or self.busy:
            return
        dialog = EntryDialog(self.vault.groups, entry, self, copy_password=self._copy_value)
        if entry is None:
            group = self._selected_group()
            if group:
                dialog.group.setCurrentIndex(dialog.group.findData(group.id))
        if self._dialog(dialog) and self.vault:
            values = dialog.values()
            if entry:
                self._change(lambda: self.vault.update_entry(entry.id, **values))
            else:
                new_entry = Entry(**values)
                if self._change(lambda: self.vault.add_entry(new_entry)):
                    folder = self.folder_items[new_entry.group_id or "ungrouped"]
                    for index in range(folder.childCount()):
                        child = folder.child(index)
                        if child.data(0, Qt.ItemDataRole.UserRole) == ("entry", new_entry.id):
                            self._select_tree_item(child)
                            break
        dialog.clear_sensitive()
        dialog.deleteLater()

    def delete_entry(self):
        entry = self.selected_entry()
        if entry and self._confirm("Delete credential?", f'Delete “{entry.title}”?'):
            self._change(lambda: self.vault.delete_entry(entry.id))

    def toggle_favorite(self):
        entry = self.selected_entry()
        if entry:
            self._change(lambda: self.vault.update_entry(entry.id, favorite=not entry.favorite))

    def _confirm(self, title, message):
        dialog = QMessageBox(QMessageBox.Icon.Question, title, message,
                             QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, self)
        dialog.setDefaultButton(QMessageBox.StandardButton.No)
        dialog.setTextFormat(Qt.TextFormat.PlainText)
        self._dialog(dialog)
        accepted = dialog.result() == QMessageBox.StandardButton.Yes and self.vault is not None
        dialog.deleteLater()
        return accepted

    def _group_name_dialog(self, title, initial=""):
        dialog = QInputDialog(self)
        dialog.setWindowTitle(title)
        dialog.setLabelText("Group name")
        dialog.setTextValue(initial)
        value = dialog.textValue() if self._dialog(dialog) else None
        dialog.setTextValue("")
        dialog.deleteLater()
        return value

    def add_group(self):
        if self.vault and not self.busy:
            parent = self._selected_group()
            title = f"New group in {self.vault.group_path(parent.id)}" if parent else "New group"
            name = self._group_name_dialog(title)
            if name is not None:
                parent_id = parent.id if parent else None
                if self._change(lambda: self.vault.add_group(name, parent_id=parent_id)):
                    self._select_tree_item(self.folder_items[self.vault.groups[-1].id])

    def _select_tree_item(self, item):
        parent = item.parent()
        while parent is not None:
            parent.setExpanded(True)
            parent = parent.parent()
        self.search.clear()
        self.navigation.setCurrentItem(item)
        self.navigation.scrollToItem(item)

    def _selected_group(self):
        item = self.navigation.currentItem()
        value = item.data(0, Qt.ItemDataRole.UserRole) if item else None
        if isinstance(value, tuple) and self.vault:
            value = self.vault.get_entry(value[1]).group_id
        return next((group for group in self.vault.groups if group.id == value), None) if self.vault else None

    def rename_group(self):
        group = self._selected_group()
        if group:
            name = self._group_name_dialog("Rename group", group.name)
            if name is not None:
                self._change(lambda: self.vault.rename_group(group.id, name))

    def delete_group(self):
        group = self._selected_group()
        if group and self._confirm("Delete group?", "Credentials in this folder will move to Ungrouped. "
                                   "Subfolders move up one level and receive a suffix if a name is taken."):
            self._change(lambda: self.vault.delete_group(group.id))

    def copy_field(self, name):
        entry = self.selected_entry()
        if entry:
            self._copy_value(getattr(entry, name))

    def _copy_value(self, value):
        if self.vault is None:
            return
        marker = secrets.token_bytes(16)
        data = QMimeData()
        data.setText(value)
        data.setData(CLIPBOARD_MARKER, QByteArray(marker))
        QApplication.clipboard().setMimeData(data)
        self.clipboard_value = marker
        seconds = self.preferences.value("clipboard_seconds", 30, type=int)
        self.clipboard_timer.start(seconds * 1000)
        self.statusBar().showMessage(f"Copied · clipboard clears in {seconds} seconds", 4000)

    def clear_clipboard(self):
        self.clipboard_timer.stop()
        data = QApplication.clipboard().mimeData()
        if self.clipboard_value is not None and data and data.data(CLIPBOARD_MARKER) == self.clipboard_value:
            QApplication.clipboard().clear()
        self.clipboard_value = None

    def backup(self):
        if not self.vault or self.busy:
            return
        def save_backup(vault, _):
            name, _ = QFileDialog.getSaveFileName(self, "Export encrypted backup", "Backup.mcvault",
                                                 "MasterCrypt vault (*.mcvault)")
            if name and self.vault is vault:
                try:
                    vault.backup(Path(name))
                except (OSError, ValueError, CryptoError) as exc:
                    self.error(exc)
                    return
                self.statusBar().showMessage("Encrypted backup saved", 4000)

        self._authorize("Export encrypted backup", save_backup)

    def security_settings(self):
        if not self.vault or self.busy:
            return
        self._run(self.session.hello.availability, self._security_form)

    def _security_form(self, hello_status):
        if not self.vault:
            return
        remembered = bool(self._saved_hello())
        dialog = SecurityDialog(self.idle.seconds // 60, self.session, self,
                                hello_status=hello_status, remembered=remembered)
        accepted = self._dialog(dialog)
        if accepted and self.vault:
            self._save_security(dialog)
        change_password = dialog.result() == 2
        dialog.clear_sensitive()
        dialog.deleteLater()
        if change_password and self.vault:
            self.change_master_password()

    def _save_security(self, dialog):
        password = dialog.master.text()
        pin = dialog.pin.text()
        method, persistent = dialog.method, dialog.persistent
        minutes = dialog.timeout_group.checkedId()
        window_id = int(self.winId())
        current = self.session
        vault = self.vault
        keep_pin = method == "pin" and current.pin_enabled and not pin
        setting = self._hello_setting()

        def configure():
            if not vault.verify_password(password):
                raise AuthenticationFailed("Incorrect master password.")
            session = SessionUnlock(hello=current.hello)
            if method == "hello" and not session.hello.verify(window_id):
                raise WindowsSecurityError("Windows verification did not succeed.")
            key = vault.session_key()
            if persistent:
                return (session, protect_account_key(key))
            if not keep_pin:
                session.configure(key, pin=pin if method == "pin" else None,
                                  hello=method == "hello")
            return (session, b"")

        def configured(result):
            session, saved_key = result
            if not keep_pin:
                self.session.clear()
                self.session = session
            self.preferences.remove(setting)
            if saved_key:
                self.preferences.setValue(setting + "/key", QByteArray(saved_key))
            self._save_timeout(minutes)

        self._run(configure, configured)

    def _save_timeout(self, minutes):
        self.idle.set_minutes(minutes)
        self.lock_control.setToolTip(f"Lock vault · Ctrl+L · Auto-lock after {minutes} min idle")
        self.preferences.setValue("lock_minutes", minutes)
        self.preferences.sync()
        if self.preferences.status() == QSettings.Status.NoError:
            self.statusBar().showMessage("Security settings saved", 4000)
        else:
            self.error(ValueError("Windows could not save your local security settings."))

    def change_master_password(self):
        if not self.vault or self.busy:
            return
        dialog = ChangePasswordDialog(self)
        accepted = self._dialog(dialog)
        current, new = dialog.current.text(), dialog.new.text()
        dialog.clear_sensitive()
        dialog.deleteLater()
        if not accepted or not self.vault:
            return
        if not self._confirm("Change master password",
                             "This changes the password protecting the current vault. Older backups "
                             "retain their previous password and encryption key. Continue?"):
            return
        try:
            self.vault.change_password(current, new)
        except (OSError, ValueError, CryptoError, subprocess.SubprocessError) as exc:
            self.error(exc)
            return
        self.preferences.remove(self._hello_setting())
        self.preferences.sync()
        self.lock_vault(full=True)
        self.statusBar().showMessage("Master password changed. Unlock with your new password.", 5000)

    def _register_windows_events(self):
        if sys.platform == "win32":
            library = ctypes.WinDLL("wtsapi32")
            library.WTSRegisterSessionNotification.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            self._windows_registered = bool(library.WTSRegisterSessionNotification(int(self.winId()), 0))
            if not self._windows_registered:
                self.statusBar().showMessage("Windows session notifications unavailable; inactivity lock remains on.")

    def nativeEvent(self, event_type, message):
        if sys.platform == "win32":
            from ctypes.wintypes import MSG

            event = MSG.from_address(int(message))
            if (event.message == 0x02B1 and event.wParam == 7) or (
                    event.message == 0x0218 and event.wParam == 4):
                self.lock_vault()
            elif event.message == 0x0218 and event.wParam in (7, 18):
                self.check_timeout()
        return False, 0

    def closeEvent(self, event):
        self.lock_vault(full=True, suspend_hello=False)
        if self.jobs:
            # Keep QObject receivers alive until outstanding native prompts finish.
            event.ignore()
            self.hide()
            QTimer.singleShot(250, self.close)
            return
        if sys.platform == "win32" and getattr(self, "_windows_registered", False):
            library = ctypes.WinDLL("wtsapi32")
            library.WTSUnRegisterSessionNotification.argtypes = [ctypes.c_void_p]
            library.WTSUnRegisterSessionNotification(int(self.winId()))
        QApplication.instance().removeEventFilter(self)
        self.browser_server.close()
        super().closeEvent(event)


def run(argv: list[str] | None = None) -> int:
    app = QApplication(argv or [])
    if sys.platform == "win32" and not QFontDatabase.families():
        QFontDatabase.addApplicationFont("C:/Windows/Fonts/segoeui.ttf")
    app.setStyle("Fusion")
    app.setStyleSheet(STYLE)
    window = MainWindow()
    window.show()
    return app.exec()
