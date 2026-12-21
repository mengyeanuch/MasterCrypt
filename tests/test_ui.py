"""Headless Qt tests for the workflows that could expose or lose credentials."""

import os
import secrets
import threading
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QEvent, QPoint, QSettings, QTimer, Qt
from PySide6.QtGui import QFontDatabase, QKeyEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QComboBox, QDialog, QFileDialog

from browser_bridge import token_digest
from session import SessionUnlock
from ui.dialogs import (
    ChangePasswordDialog, CreateVaultDialog, EntryDialog, PasswordPromptDialog, SecurityDialog,
)
from ui.main_window import MainWindow, STYLE
from vault import Entry, Vault

PASSWORD = "a long test passphrase"


@pytest.fixture(scope="module")
def app():
    application = QApplication.instance() or QApplication([])
    if not QFontDatabase.families() and Path("C:/Windows/Fonts/segoeui.ttf").exists():
        QFontDatabase.addApplicationFont("C:/Windows/Fonts/segoeui.ttf")
    application.setStyle("Fusion")
    application.setStyleSheet(STYLE)
    return application


def wait_for(predicate, timeout=10):
    deadline = time.monotonic() + timeout
    while not predicate() and time.monotonic() < deadline:
        QTest.qWait(20)
    assert predicate(), "Background operation did not finish"


@pytest.fixture
def window(app, tmp_path):
    preferences = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    widget = MainWindow(preferences=preferences, register_events=False)
    vault = Vault.create(tmp_path / "vault.mcvault", PASSWORD)
    group = vault.add_group("School")
    vault.add_entry(Entry("Portal", "student", "secret", group_id=group.id, favorite=True))
    vault.add_entry(Entry("Example", "other", "another secret"))
    vault.save()
    widget._opened(vault)
    widget.show()
    app.processEvents()
    yield widget
    wait_for(lambda: not widget.busy)
    widget.close()
    app.processEvents()


def test_search_group_filter_and_details(window):
    window.navigation.setCurrentItem(window.navigation.topLevelItem(1))  # Favorites
    assert window.entry_list.count() == 1
    window.search.setText("student")
    assert window.entry_list.count() == 1
    window.entry_list.setCurrentRow(0)
    assert window.detail_fields["password"].text() == "secret"
    assert window.detail_fields["password"].echoMode().name == "Password"
    window.search.setText("other")
    assert window.entry_list.count() == 0
    assert window.detail_fields["password"].text() == ""


def test_csv_import_ui_maps_fields_and_saves_replacement(window, monkeypatch, tmp_path):
    old = next(entry for entry in window.vault.entries if entry.title == "Portal")
    csv_path = tmp_path / "updated.csv"
    csv_path.write_text("Name,User Name,Password,Group,Modified Time\n"
                        'Portal,student," replacement ",School,2025-09-09T10:00:00Z\n', encoding="utf-8")
    selections = iter(("Generic CSV", "Replace matching entries"))
    monkeypatch.setattr(window, "_choose", lambda *_: next(selections))
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *_: (str(csv_path), ""))

    def mapping(form):
        selections = {combo.accessibleName(): combo.currentData() for combo in form.findChildren(QComboBox)}
        assert selections["Group / folder"] == "Group"
        assert selections["Modified time"] == "Modified Time"
        return True

    monkeypatch.setattr(window, "_dialog", mapping)

    def confirm(_, message):
        assert "Entries to replace: 1" in message and "Passwords to replace: 1" in message
        assert " replacement " not in message
        return True

    monkeypatch.setattr(window, "_confirm", confirm)
    window.import_records()
    reopened = Vault.open(window.path, PASSWORD)
    assert len(reopened.entries) == 2
    updated = reopened.get_entry(old.id)
    assert updated.password == " replacement "
    assert updated.group_id == old.group_id
    assert updated.modified_at == "2025-09-09T10:00:00Z"


def test_edit_entry_saves_new_password(window, monkeypatch):
    window.entry_list.setCurrentRow(0)
    entry_id = window.selected_entry().id

    def edit(dialog):
        dialog.fields["password"].setText(" updated manually ")
        dialog.accept()
        return dialog.result() == QDialog.DialogCode.Accepted

    monkeypatch.setattr(window, "_dialog", edit)
    window.edit_entry()
    assert window.detail_fields["password"].text() == " updated manually "
    assert Vault.open(window.path, PASSWORD).get_entry(entry_id).password == " updated manually "


def test_browser_connect_requires_desktop_approval_and_survives_lock(window, monkeypatch):
    token = secrets.token_urlsafe(32)
    connect = {"action": "connect", "token": token}
    assert window._browser_request(connect) == {"state": "disabled"}
    window.preferences.setValue("browser_enabled", True)
    approval = []
    monkeypatch.setattr(window, "_confirm", lambda title, text: token_digest(token)[:6].upper() in text)
    monkeypatch.setattr(window, "_authorize", lambda title, callback: approval.append(callback))
    assert window._browser_request(connect) == {"state": "approval"}
    assert window._browser_request({"action": "status", "token": token}) == {"state": "unauthorized"}
    wait_for(lambda: bool(approval))
    approval[0](window.vault, PASSWORD)
    assert window._browser_request({"action": "status", "token": token})["state"] == "connected"

    window.lock_vault()
    raised = []
    monkeypatch.setattr(window, "_show_browser_unlock", lambda: raised.append(True))
    assert window._browser_request({"action": "unlock", "token": secrets.token_urlsafe(32)}) == {
        "state": "unauthorized"}
    assert window._browser_request({"action": "unlock", "token": token}) == {"state": "locked"}
    wait_for(lambda: bool(raised))
    window._opened(Vault.open(window.path, PASSWORD))
    assert window._browser_request({"action": "status", "token": token})["state"] == "connected"


def test_confirmed_changes_persist_and_failures_roll_back(window, monkeypatch):
    monkeypatch.setattr(window, "_choose", lambda *_: "Discard changes")
    window._change(lambda: window.vault.add_entry(Entry("Saved example")))
    assert len(Vault.open(window.path, PASSWORD).entries) == 3
    errors = []
    monkeypatch.setattr(window, "error", errors.append)

    def fail():
        raise OSError("Disk full")

    monkeypatch.setattr(window.vault, "save", fail)
    window._change(lambda: window.vault.add_entry(Entry("Must not survive")))
    assert len(window.vault.entries) == 3
    assert len(Vault.open(window.path, PASSWORD).entries) == 3
    assert len(errors) == 1


def test_lock_clears_views_dialogs_and_owned_clipboard(window):
    window.entry_list.setCurrentRow(0)
    window.copy_field("password")
    dialog = EntryDialog(window.vault.groups, window.vault.entries[0], window)
    QTimer.singleShot(10, window.lock_vault)
    assert not window._dialog(dialog)
    assert window.vault is None
    assert dialog.fields["password"].text() == ""
    assert window.detail_fields["password"].text() == ""
    assert window.entry_list.count() == 0
    assert QApplication.clipboard().text() == ""
    dialog.deleteLater()


def test_clipboard_cleanup_preserves_a_newer_copy(window):
    window.entry_list.setCurrentRow(0)
    window.copy_field("password")
    QApplication.clipboard().setText("unrelated text")
    window.clear_clipboard()
    assert QApplication.clipboard().text() == "unrelated text"


def test_ordinary_and_full_lock_have_different_session_access(window):
    window.session.configure(window.vault.session_key(), pin="867530", hello=False)
    window.lock_vault()
    assert window.session.pin_enabled
    assert window.pin_button.isVisible()
    window.lock_vault(full=True)
    assert not window.session.pin_enabled
    assert not window.pin_button.isVisible()


def test_inactivity_cannot_be_bypassed_by_first_keypress(window):
    window.idle.touch(time.time() - window.idle.seconds - 1)
    event = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_A, Qt.KeyboardModifier.NoModifier)
    assert window.eventFilter(window.search, event)
    assert window.vault is None


def test_background_work_does_not_reset_inactivity(window):
    window.idle.touch(time.time() - window.idle.seconds - 1)
    window.check_timeout()
    assert window.vault is None


def test_master_and_pin_unlock_roundtrip(window, monkeypatch):
    errors = []
    monkeypatch.setattr(window, "error", errors.append)
    window.session.configure(window.vault.session_key(), pin="867530", hello=False)
    window.lock_vault()
    window.unlock_pin_field.setText("867530")
    window.unlock_pin()
    wait_for(lambda: not window.busy)
    assert window.vault is not None
    window.lock_vault(full=True)
    window.unlock_password.setText("incorrect")
    window.unlock_master()
    wait_for(lambda: not window.busy)
    assert window.vault is None and errors
    window.unlock_password.setText(PASSWORD)
    window.unlock_master()
    wait_for(lambda: not window.busy)
    assert window.vault is not None


def test_stale_unlock_result_cannot_reopen_after_full_lock(window):
    path = window.path
    window.lock_vault()
    started = threading.Event()
    finish = threading.Event()

    def unlock():
        started.set()
        assert finish.wait(5)
        return Vault.open(path, PASSWORD)

    window._run(unlock, window._opened)
    wait_for(started.is_set)
    window.lock_vault(full=True)
    finish.set()
    wait_for(lambda: not window.busy)
    assert window.vault is None
    assert window.stack.currentWidget() is window.locked_page


def test_quick_unlock_requires_consent_and_matching_pin(window, monkeypatch):
    dialog = SecurityDialog(5, SessionUnlock(), window)
    errors = []
    monkeypatch.setattr(dialog, "error", errors.append)
    dialog.show()
    assert dialog.pin_enabled.isVisible()
    assert not dialog.pin.isVisible()
    QTest.mouseClick(dialog.pin_enabled, Qt.MouseButton.LeftButton)
    assert dialog.pin.isVisible()
    dialog.pin.setText("867530")
    dialog.confirm_pin.setText("867530")
    dialog.master.setText(PASSWORD)
    dialog.accept()
    assert dialog.result() != QDialog.DialogCode.Accepted
    assert errors
    dialog.consent.setChecked(True)
    dialog.accept()
    assert dialog.result() == QDialog.DialogCode.Accepted
    dialog.clear_sensitive()
    dialog.deleteLater()


def test_group_name_dialog_reads_confirmed_input(window):
    def fill():
        dialog = next(iter(window.dialogs))
        dialog.setTextValue("Personal")
        dialog.accept()

    QTimer.singleShot(10, fill)
    window.add_group()
    assert any(group.name == "Personal" for group in window.vault.groups)


def test_security_settings_save_timeout_and_pin(window, monkeypatch):
    monkeypatch.setattr(window.session.hello, "availability", lambda: (False, "Unavailable"))

    def accept_security(dialog):
        dialog.timeout_group.button(1).click()
        dialog.pin_enabled.setChecked(True)
        dialog.pin.setText("867530")
        dialog.confirm_pin.setText("867530")
        dialog.consent.setChecked(True)
        dialog.master.setText(PASSWORD)
        assert not dialog.hello.isEnabled()
        return True

    monkeypatch.setattr(window, "_dialog", accept_security)
    window.security_settings()
    wait_for(lambda: not window.busy and window.session.pin_enabled)
    assert window.idle.seconds == 60
    assert window.preferences.value("lock_minutes", type=int) == 1


def test_windows_lock_message_locks_vault(window):
    import ctypes
    import sys

    if sys.platform != "win32":
        pytest.skip("Windows message format")
    from ctypes.wintypes import MSG

    message = MSG()
    message.message = 0x02B1
    message.wParam = 7
    window.nativeEvent(b"windows_generic_MSG", ctypes.addressof(message))
    assert window.vault is None


def test_windows_suspend_message_locks_vault(window):
    import ctypes
    import sys

    if sys.platform != "win32":
        pytest.skip("Windows message format")
    from ctypes.wintypes import MSG

    message = MSG()
    message.message = 0x0218
    message.wParam = 4
    window.nativeEvent(b"windows_generic_MSG", ctypes.addressof(message))
    assert window.vault is None


def test_render_desktop_and_locked_state(window, tmp_path):
    window.entry_list.setCurrentRow(0)
    assert window.grab().save(str(tmp_path / "desktop.png"))
    window.lock_vault(full=True)
    assert window.grab().save(str(tmp_path / "locked.png"))


def test_folder_tree_opens_nested_credentials_and_survives_lock(window):
    root = window.vault.groups[0]
    child = window.vault.add_group("Year 3", parent_id=root.id)
    entry = window.vault.add_entry(Entry("Nested login", "nested user", "nested secret", group_id=child.id))
    window.vault.save()
    window.refresh_navigation()
    root_item = window.folder_items[root.id]
    child_item = window.folder_items[child.id]
    assert child_item.parent() is root_item
    window.navigation.setCurrentItem(root_item)
    window._expand_folder(root_item)
    assert root_item.isExpanded()
    rect = window.navigation.visualItemRect(root_item)
    branch = QPoint(rect.left() - window.navigation.indentation() // 2, rect.center().y())
    QTest.mouseClick(window.navigation.viewport(), Qt.MouseButton.LeftButton, pos=branch)
    assert not root_item.isExpanded()
    QTest.mouseClick(window.navigation.viewport(), Qt.MouseButton.LeftButton, pos=branch)
    assert root_item.isExpanded()
    assert window.entry_list.count() == 2
    window.navigation.setCurrentItem(child_item.child(0))
    assert window.selected_entry().id == entry.id
    assert window.detail_fields["password"].text() == "nested secret"
    assert window.detail_group.text() == "School / Year 3"
    path = window.path
    window.lock_vault(full=True)
    assert not window.folder_items
    window._opened(Vault.open(path, PASSWORD))
    assert window.folder_items[child.id].parent() is window.folder_items[root.id]


def test_group_menu_actions_preserve_nested_groups(window, monkeypatch):
    window._update_group_actions()
    assert not window.rename_group_action.isEnabled()
    root = window.vault.groups[0]
    window.navigation.setCurrentItem(window.folder_items[root.id])
    window._update_group_actions()
    assert window.rename_group_action.isEnabled()
    monkeypatch.setattr(window, "_group_name_dialog", lambda *args: "Nested folder")
    window.add_group()
    nested = next(group for group in window.vault.groups if group.name == "Nested folder")
    assert nested.parent_id == root.id
    window.navigation.setCurrentItem(window.folder_items[nested.id])
    monkeypatch.setattr(window, "_group_name_dialog", lambda *args: "Renamed folder")
    window.rename_group_action.trigger()
    assert Vault.open(window.path, PASSWORD).group_path(nested.id) == "School / Renamed folder"
    monkeypatch.setattr(window, "_confirm", lambda *args: True)
    window.delete_group_action.trigger()
    assert all(group.id != nested.id for group in Vault.open(window.path, PASSWORD).groups)


def test_header_generator_copies_and_full_lock_clears_clipboard(window, monkeypatch):
    def accept_generator(dialog):
        assert len(dialog.output.text()) == 20
        dialog.length.setValue(64)
        dialog.copy.click()
        return True

    monkeypatch.setattr(window, "_dialog", accept_generator)
    window.open_generator()
    assert len(QApplication.clipboard().text()) == 64
    assert window.clipboard_timer.isActive()
    window.session.configure(window.vault.session_key(), pin="867530", hello=False)
    window.full_lock_control.trigger()
    assert window.vault is None
    assert not window.session.pin_enabled
    assert QApplication.clipboard().text() == ""
    assert window.details_stack.currentIndex() == 0
    assert window.other_vaults_button.isVisible()


def test_reveal_and_credential_menu_actions(window, monkeypatch):
    window.entry_list.setCurrentRow(0)
    assert window.details_stack.currentIndex() == 1
    window.reveal.trigger()
    assert window.detail_fields["password"].echoMode().name == "Normal"
    assert window.reveal.text() == "Hide password"
    window.reveal.trigger()
    assert window.detail_fields["password"].echoMode().name == "Password"
    selected = window.selected_entry()
    window.copy_url_action.trigger()
    assert QApplication.clipboard().text() == selected.url
    monkeypatch.setattr(window, "_confirm", lambda *args: True)
    window.delete_entry_action.trigger()
    assert all(entry.id != selected.id for entry in Vault.open(window.path, PASSWORD).entries)


def test_persistent_hello_survives_reopen_and_full_lock_requires_password(window, monkeypatch):
    from PySide6.QtCore import QByteArray
    from windows_security import WindowsHello

    monkeypatch.setattr(WindowsHello, "verify", lambda *_: True)
    monkeypatch.setattr("ui.main_window.protect_account_key",
                        lambda key, *, decrypt=False: key[6:] if decrypt else b"mock: " + key)
    path = window.path
    setting = window._hello_setting()

    def setup(dialog):
        dialog.pin_enabled.setChecked(True)
        assert not dialog.pin.isHidden()
        dialog.hello.setChecked(True)
        assert not dialog.pin_enabled.isChecked()
        assert dialog.pin.isHidden()
        dialog.hello_duration.setCurrentIndex(1)
        dialog.master.setText(PASSWORD)
        dialog.consent.setChecked(True)
        dialog.accept()
        return True

    monkeypatch.setattr(window, "_dialog", setup)
    window._security_form((True, "Ready"))
    wait_for(lambda: not window.busy)
    assert isinstance(window.preferences.value(setting + "/key"), QByteArray)
    assert not window.session.pin_enabled and not window.session.hello_enabled
    window._switch_path(path)
    window._show_locked()
    assert window.hello_button.isVisible()
    window.unlock_hello()
    wait_for(lambda: not window.busy)
    assert window.vault is not None
    window.full_lock_control.trigger()
    assert not window.hello_button.isVisible()
    window._switch_path(path)
    window._show_locked()
    assert not window.hello_button.isVisible()
    window.unlock_password.setText(PASSWORD)
    window.unlock_master()
    wait_for(lambda: not window.busy)
    window.lock_control.click()
    assert window.hello_button.isVisible()


def test_pin_requires_master_unlock_in_this_session(window, monkeypatch):
    key = window.vault.session_key()
    window.lock_vault(full=True)
    window.session.configure(key, pin="867530", hello=False)
    window._session_authenticated = False
    window._show_locked()
    assert not window.pin_button.isVisible()
    assert not window.unlock_pin_field.isVisible()
    errors = []
    monkeypatch.setattr(window, "error", errors.append)
    window.unlock_pin_field.setText("867530")
    window.unlock_pin()
    assert errors and window.vault is None
    window._session_authenticated = True
    window._show_locked()
    assert window.pin_button.isVisible()
    assert window.unlock_pin_field.isVisible()


def test_new_window_defaults_to_two_minute_autolock(app, tmp_path):
    preferences = QSettings(str(tmp_path / "defaults.ini"), QSettings.Format.IniFormat)
    widget = MainWindow(preferences=preferences, register_events=False)
    try:
        assert widget.idle.seconds == 120
        assert preferences.value("lock_minutes", 2, type=int) == 2
    finally:
        widget.close()


def test_vault_menu_offers_both_lock_modes(window):
    texts = [action.text() for action in window.vault_menu.actions()]
    assert "Lock (PIN or master password)" in texts
    assert "Fully lock (master password required)" in texts


def test_entry_dialog_hides_extra_fields_and_preserves_data(window):
    entry = Entry("Portal", tags=["work"], custom_fields={"plan": "pro"},
                  attachments={"note.txt": "YQ=="})
    dialog = EntryDialog(window.vault.groups, entry, window)
    assert not hasattr(dialog, "attachment_button")
    assert dialog.favorite.isChecked() is False
    assert dialog.favorite.parent() is not None
    values = dialog.values()
    assert values["tags"] == ["work"]
    assert values["custom_fields"] == {"plan": "pro"}
    assert values["attachments"] == {"note.txt": "YQ=="}
    dialog.favorite.setChecked(True)
    assert dialog.values()["favorite"] is True
    dialog.clear_sensitive()
    dialog.deleteLater()


def test_password_prompt_has_reveal_toggle(window):
    dialog = PasswordPromptDialog("Confirm", "Master password", window)
    dialog.password.setText("secret")
    dialog.password.reveal_action.trigger()
    assert dialog.password.echoMode().name == "Normal"
    dialog.password.reveal_action.trigger()
    assert dialog.password.echoMode().name == "Password"
    dialog.clear_sensitive()
    dialog.deleteLater()


def test_create_vault_dialog_validates_optional_pin(window, monkeypatch):
    dialog = CreateVaultDialog(window)
    errors = []
    monkeypatch.setattr(dialog, "error", errors.append)
    dialog.password.setText(PASSWORD)
    dialog.confirm.setText(PASSWORD)
    dialog.pin.setText("1234")
    dialog.confirm_pin.setText("1234")
    dialog.accept()
    assert errors and dialog.result() != QDialog.DialogCode.Accepted
    dialog.pin.setText("867530")
    dialog.confirm_pin.setText("999999")
    dialog.accept()
    assert len(errors) == 2
    dialog.confirm_pin.setText("867530")
    dialog.accept()
    assert dialog.result() == QDialog.DialogCode.Accepted
    dialog.clear_sensitive()
    dialog.deleteLater()


def test_create_vault_dialog_enforces_strong_master_password(window, monkeypatch):
    dialog = CreateVaultDialog(window)
    errors = []
    monkeypatch.setattr(dialog, "error", errors.append)
    dialog.password.setText("short")
    dialog.confirm.setText("short")
    dialog.accept()
    assert errors and dialog.result() != QDialog.DialogCode.Accepted
    dialog.password.setText("Password123!")
    dialog.confirm.setText("Password123!")
    dialog.accept()
    assert len(errors) == 2 and dialog.result() != QDialog.DialogCode.Accepted
    dialog.password.setText(PASSWORD)
    dialog.confirm.setText(PASSWORD)
    dialog.accept()
    assert dialog.result() == QDialog.DialogCode.Accepted
    dialog.clear_sensitive()
    dialog.deleteLater()


def test_change_password_dialog_enforces_strong_new_password(window, monkeypatch):
    dialog = ChangePasswordDialog(window)
    errors = []
    monkeypatch.setattr(dialog, "error", errors.append)
    dialog.current.setText(PASSWORD)
    dialog.new.setText("short")
    dialog.confirm.setText("short")
    dialog.accept()
    assert errors and dialog.result() != QDialog.DialogCode.Accepted
    dialog.new.setText("a different strong master passphrase")
    dialog.confirm.setText("a different strong master passphrase")
    dialog.accept()
    assert dialog.result() == QDialog.DialogCode.Accepted
    dialog.clear_sensitive()
    dialog.deleteLater()



