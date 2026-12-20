"""Import, export, browser, backup, and maintenance workflows."""

from pathlib import Path
from datetime import datetime, timezone
import time

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QFileDialog, QInputDialog, QLineEdit, QComboBox, QDialogButtonBox

import crypto
import storage
import transfer
from keepass_import import keepass_preview
from sitesafety import web_destination
from ui.dialogs import FormDialog, PasswordPromptDialog
from browser_bridge import request, socket_name, token_digest
from windows_security import protect_window


class VaultWorkflows:
    def save_attachment(self):
        entry = self.selected_entry()
        if not entry or not entry.attachments:
            return
        key = self._choose("Save attachment", "Attachment", list(entry.attachments))
        if not key or not self.vault:
            return
        if not self._confirm("Save plaintext attachment?", "The exported file will be readable outside MasterCrypt."):
            return
        filename, _ = QFileDialog.getSaveFileName(self, "Save plaintext attachment")
        if filename and self.vault:
            try:
                path = Path(filename)
                with path.open("xb") as output:
                    storage._restrict_access(path)
                    output.write(storage.decode_binary(entry.attachments[key]))
            except (OSError, ValueError) as exc:
                self.error(exc)

    def privacy_settings(self):
        def change(vault, _):
            form = FormDialog("Protection and privacy", self)
            from PySide6.QtWidgets import QCheckBox, QSpinBox, QLabel
            capture = QCheckBox("Request screen capture protection")
            capture.setChecked(self.capture_enabled)
            seconds = QSpinBox()
            seconds.setRange(5, 300)
            seconds.setValue(self.preferences.value("clipboard_seconds", 30, type=int))
            network = QLabel("Vault access is offline. Favicon downloads, telemetry, breach queries "
                             "and background update checks are unavailable.")
            network.setWordWrap(True)
            form.form.addRow(capture)
            form.form.addRow("Clipboard expiry (seconds)", seconds)
            form.form.addRow(network)
            form.finish()
            if self._dialog(form) and self.vault is vault:
                self.capture_enabled = capture.isChecked()
                self.capture_supported = protect_window(int(self.winId()), self.capture_enabled)
                self.capture_status.setText("Capture protection on" if self.capture_enabled and self.capture_supported
                                            else "Capture protection unavailable" if self.capture_enabled
                                            else "Capture protection off")
                self.preferences.setValue("capture_enabled", self.capture_enabled)
                self.preferences.setValue("clipboard_seconds", seconds.value())
                self.preferences.sync()
            form.deleteLater()

        self._authorize("Protection and privacy", change)

    def _backup_setting(self):
        return self._hello_setting().replace("windows_hello/", "scheduled_backups/", 1)

    def backup_settings(self):
        def change(vault, _):
            from PySide6.QtWidgets import QSpinBox, QPushButton
            form = FormDialog("Encrypted backup schedule", self)
            key = self._backup_setting()
            folder = QLineEdit(self.preferences.value(key + "/folder", "", type=str))
            browse = QPushButton("Choose backup folder")

            def select_folder():
                selected = QFileDialog.getExistingDirectory(form, "Choose backup folder", folder.text())
                if selected:
                    folder.setText(selected)

            browse.clicked.connect(select_folder)
            hours = QSpinBox()
            hours.setRange(0, 720)
            hours.setValue(self.preferences.value(key + "/hours", 0, type=int))
            keep = QSpinBox()
            keep.setRange(1, 100)
            keep.setValue(self.preferences.value(key + "/keep", 10, type=int))
            form.form.addRow("Destination", folder)
            form.form.addRow(browse)
            form.form.addRow("Interval in hours (0 disables)", hours)
            form.form.addRow("Keep latest copies", keep)
            form.form.addRow("Last verified", self.preferences.value(key + "/last", "Never", type=str))
            form.finish()
            if self._dialog(form) and self.vault is vault:
                for name, value in (("folder", folder.text()), ("hours", hours.value()), ("keep", keep.value())):
                    self.preferences.setValue(key + "/" + name, value)
                self.preferences.sync()
                self._automatic_backup()
            form.deleteLater()

        self._authorize("Backup settings", change)

    def _automatic_backup(self):
        if not self.vault or self.busy:
            return
        key = self._backup_setting()
        hours = self.preferences.value(key + "/hours", 0, type=int)
        directory = self.preferences.value(key + "/folder", "", type=str)
        if not hours or not directory:
            return
        now = datetime.now(timezone.utc)
        last = self.preferences.value(key + "/last", "", type=str)
        if last:
            try:
                if (now - datetime.fromisoformat(last)).total_seconds() < 3600 * hours:
                    return
            except ValueError:
                pass
        prefix = "MasterCrypt-" + key.rsplit("/", 1)[-1][:16] + "-"
        path = Path(directory) / (prefix + now.strftime("%Y%m%dT%H%M%S%fZ") + ".mcvault")
        try:
            self.vault.backup(path)
            verified = self.vault.open_with_key(path, self.vault.session_key())
            verified.lock()
            copies = sorted(Path(directory).glob(prefix + "*.mcvault"), reverse=True)
            keep = self.preferences.value(key + "/keep", 10, type=int)
            for old in copies[keep:]:
                suffix = old.stem.removeprefix(prefix)
                if len(suffix) == 22 and suffix.endswith("Z") and suffix.replace("T", "").replace("Z", "").isdigit():
                    if old.resolve() != self.vault.path.resolve():
                        old.unlink()
            self.preferences.setValue(key + "/last", now.isoformat())
            self.backup_status.setText("Backup verified")
        except (OSError, ValueError, crypto.CryptoError):
            self.backup_status.setText("Backup failed")

    def _browser_key(self):
        return self._hello_setting().replace("windows_hello/", "browser_authorization/", 1)

    def _browser_paired(self):
        return bool(self.path and self.preferences.value(self._browser_key()))

    def _refresh_browser_status(self):
        badge = getattr(self, "browser_badge", None)
        if badge is None:
            return
        enabled = self.preferences.value("browser_enabled", False, type=bool)
        server = getattr(self, "browser_server", None)
        listening = server is not None and server.isListening()
        paired = self._browser_paired()
        unlocked = self.vault is not None
        last = getattr(self, "_browser_last_contact", None)
        recent = last is not None and time.monotonic() - last < 45
        if not enabled or not listening:
            key, label, tip = "off", "Browser off", "Browser connections are off. Click to set up."
        elif unlocked and paired and recent:
            key, label, tip = ("connected", "Browser connected",
                               "The browser extension is paired and active. Click for browser settings.")
        elif unlocked and paired:
            key, label, tip = ("paired", "Browser paired",
                               "The extension is paired. Open the extension popup to use it.")
        elif paired:
            key, label, tip = ("locked", "Browser locked",
                               "The extension is paired. Unlock the vault to connect.")
        else:
            key, label, tip = ("waiting", "Browser unpaired",
                               "Open the browser extension and click Connect.")
        text = "● " + label
        view = (key, text, tip)
        if getattr(self, "_browser_badge_view", None) == view:
            return
        self._browser_badge_view = view
        badge.setText(text)
        badge.setToolTip(tip)
        badge.setAccessibleName(tip)
        badge.setProperty("state", key)
        badge.style().unpolish(badge)
        badge.style().polish(badge)
        badge.update()
        status = getattr(self, "browser_status", None)
        if status is not None:
            status.setText(text)

    def _browser_request(self, message):
        enabled = self.preferences.value("browser_enabled", False, type=bool)
        vault = self.vault
        action = message.get("action")
        if not enabled:
            return {"state": "disabled"} if action in ("connect", "status") else {"state": "disconnected"}
        self._browser_last_contact = time.monotonic()
        self._refresh_browser_status()
        if action == "connect":
            return self._request_browser_connection(message)
        if action == "status" and vault is None and message.get("token"):
            digest = token_digest(message["token"])
            if not self.path or not digest or digest != self.preferences.value(self._browser_key()):
                return {"state": "unauthorized"}
        if action == "unlock":
            digest = token_digest(message.get("token"))
            if not self.path or not digest or digest != self.preferences.value(self._browser_key()):
                return {"state": "unauthorized"}
            if vault is None:
                from PySide6.QtCore import QTimer
                QTimer.singleShot(0, self._show_browser_unlock)
                return {"state": "locked"}
        if self.busy or (vault and self.idle.expired()):
            return {"state": "locked"}
        if vault and vault.browser.get("token_hash") != self.preferences.value(self._browser_key()):
            return {"state": "unauthorized"} if enabled else {"state": "disconnected"}
        response = request(vault, message, enabled=enabled)
        if response["state"] == "pending":
            if self.browser_prompt_pending or self.dialogs:
                return {"state": "blocked"}
            self.browser_prompt_pending = True
            from PySide6.QtCore import QTimer
            from vault import Entry
            epoch = self.epoch
            approved_token = vault.browser.get("token_hash")

            def prompt():
                try:
                    if self.epoch != epoch or self.busy or not self.vault or self.idle.expired():
                        return
                    if not self._confirm("Browser credential", f"Save or update the credential for {response['host']}?"):
                        return
                    if self.epoch != epoch or vault.browser.get("token_hash") != approved_token:
                        return
                    if response["id"]:
                        self._change(lambda: vault.update_entry(response["id"], password=response["password"]))
                    else:
                        self._change(lambda: vault.add_entry(Entry(response["host"], response["username"],
                                                                   response["password"], response["url"])))
                finally:
                    self.browser_prompt_pending = False

            QTimer.singleShot(0, prompt)
            return {"state": "pending"}
        return response

    def _raise_desktop(self):
        if self.isMinimized():
            self.showNormal()
        self.raise_()
        self.activateWindow()

    def _show_browser_unlock(self):
        if self.vault is None:
            self._raise_desktop()
            self.unlock_password.setFocus()

    def _request_browser_connection(self, message):
        from PySide6.QtCore import QTimer

        digest = token_digest(message.get("token"))
        if not digest:
            return {"state": "unauthorized"}
        vault = self.vault
        if vault is None or self.busy or self.idle.expired():
            return {"state": "locked"}
        if vault._header["format_version"] != crypto.CURRENT_FORMAT_VERSION:
            return {"state": "upgrade"}
        if digest == vault.browser.get("token_hash") == self.preferences.value(self._browser_key()):
            return {"state": "connected"}
        if self.browser_prompt_pending or self.dialogs:
            return {"state": "busy"}
        self.browser_prompt_pending = True
        epoch = self.epoch

        def request_approval():
            try:
                if epoch != self.epoch or self.vault is not vault or self.idle.expired():
                    return
                # Leave the browser popup visible so the user can read the code.
                code = digest[:6].upper()
                if not self._confirm("Connect browser", f"Allow the browser showing code {code} "
                                      "to use this vault? Approve only if the codes match."):
                    return

                def authorize_connection(current, _):
                    if current is not vault:
                        return

                    def save_connection():
                        vault.browser["token_hash"] = digest

                    if self._change(save_connection):
                        self.preferences.setValue(self._browser_key(), digest)
                        self.preferences.sync()
                        self._refresh_browser_status()

                self._authorize("Connect browser", authorize_connection)
            finally:
                self.browser_prompt_pending = False

        QTimer.singleShot(0, request_approval)
        return {"state": "approval"}

    def browser_settings(self):
        if not self.vault or self.busy:
            return
        from PySide6.QtWidgets import QCheckBox, QLabel, QPushButton

        vault = self.vault
        enabled = self.preferences.value("browser_enabled", False, type=bool)
        form = FormDialog("Browser connection", self)
        checkbox = QCheckBox("Allow browser connections")
        checkbox.setChecked(enabled)
        paired = self._browser_paired()
        status = QLabel("This vault is paired with the browser extension." if paired and enabled else
                        "This vault is paired, but browser connections are off." if paired else
                        "Open the browser extension and click Connect after enabling this setting." if enabled else
                        "Browser connections are off. Enable them to connect the extension.")
        status.setWordWrap(True)
        form.form.addRow(checkbox)
        form.form.addRow(status)
        setup = QPushButton("Set up Chrome or Edge…")
        setup.clicked.connect(self._setup_browser)
        form.form.addRow(setup)
        revoke = QCheckBox("Disconnect the browser from this vault")
        if paired:
            form.form.addRow(revoke)
        form.finish()
        accepted = self._dialog(form)
        allow, disconnect = checkbox.isChecked(), revoke.isChecked()
        form.deleteLater()
        if not accepted or self.vault is not vault or (allow == enabled and not disconnect):
            return

        def apply(current, _):
            if allow and not (self.browser_server.isListening() or self.browser_server.listen(socket_name())):
                self.error(OSError("Browser connection is unavailable. Close any other MasterCrypt window."))
                return
            self.preferences.setValue("browser_enabled", allow)
            if disconnect:
                self.preferences.remove(self._browser_key())
            self.preferences.sync()
            self._browser_last_contact = None
            self._refresh_browser_status()
            if disconnect:
                self._change(lambda: current.browser.pop("token_hash", None))

        self._authorize("Browser connection", apply)

    def _setup_browser(self):
        from PySide6.QtWidgets import QLabel
        from install_browser_host import register_host
        import subprocess
        import sys

        if not self.vault:
            return
        form = FormDialog("Set up your browser", self)
        instructions = QLabel("In your browser’s Extensions page, turn on Developer mode, choose "
                              "Load unpacked, and select MasterCrypt’s browser folder. Copy the ID "
                              "from the MasterCrypt extension card.")
        instructions.setWordWrap(True)
        choices = QComboBox()
        choices.addItem("Chrome", "chrome")
        choices.addItem("Edge", "edge")
        if sys.platform != "win32":
            choices.addItem("Chromium", "chromium")
        extension_id = QLineEdit()
        extension_id.setMaxLength(32)
        form.form.addRow(instructions)
        form.form.addRow("Browser", choices)
        form.form.addRow("Extension ID", extension_id)
        form.finish()
        accepted = self._dialog(form)
        id_, browser = extension_id.text(), choices.currentData()
        form.deleteLater()
        if not accepted or not self.vault:
            return
        try:
            register_host(id_, browser)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            self.error(exc)
        else:
            self.statusBar().showMessage("Browser installed. Allow connections and click Save.", 6000)

    def _ask_text(self, title, label, *, password=False):
        if password:
            dialog = PasswordPromptDialog(title, label, self)
            value = dialog.password.text() if self._dialog(dialog) else None
            dialog.clear_sensitive()
            dialog.deleteLater()
            return value
        dialog = QInputDialog(self)
        dialog.setWindowTitle(title)
        dialog.setLabelText(label)
        value = dialog.textValue() if self._dialog(dialog) else None
        dialog.setTextValue("")
        dialog.deleteLater()
        return value

    def _choose(self, title, label, options):
        dialog = QInputDialog(self)
        dialog.setWindowTitle(title)
        dialog.setLabelText(label)
        dialog.setComboBoxItems(options)
        value = dialog.textValue() if self._dialog(dialog) else None
        dialog.deleteLater()
        return value

    def _authorize(self, action, callback):
        if not self.vault or self.busy:
            return
        password = self._ask_text(action, "Confirm your master password", password=True)
        if password is None or not self.vault:
            return
        vault = self.vault

        def verified():
            if not vault.verify_password(password):
                raise crypto.AuthenticationFailed()

        self._run(verified, lambda _: callback(vault, password))

    def open_website(self):
        entry = self.selected_entry()
        if not entry:
            return
        try:
            _, host = web_destination(entry.url)
            url = QUrl(entry.url, QUrl.ParsingMode.StrictMode)
            if not url.isValid() or web_destination(url.toString()) != web_destination(entry.url):
                raise ValueError("Invalid website URL.")
        except (ValueError, UnicodeError) as exc:
            self.error(exc)
            return
        if self._confirm("Open website?", f"Open {host} in your default browser?"):
            QDesktopServices.openUrl(url)

    def import_records(self):
        if not self.vault or self.busy:
            return
        format_ = self._choose("Import records", "Source format",
                               ["MasterCrypt portable JSON", "Generic CSV", "Bitwarden JSON",
                                "Proton Pass JSON or ZIP", "1Password 1PUX", "KeePass KDBX"])
        if not format_:
            return
        file_filter = "KeePass databases (*.kdbx)" if format_ == "KeePass KDBX" else "All files (*)"
        filename, _ = QFileDialog.getOpenFileName(self, "Choose source file", "", file_filter)
        if not filename or not self.vault:
            return
        try:
            raw = storage.read_bounded(Path(filename))
            if format_ == "KeePass KDBX":
                method = self._choose("Open KeePass database", "Database protection",
                                      ["Password", "Password and key file", "Key file only"])
                if not method or not self.vault:
                    return
                key_file = None
                if method != "Password":
                    name, _ = QFileDialog.getOpenFileName(self, "Choose KeePass key file")
                    if not name:
                        return
                    key_file = Path(name)
                password = None
                if method != "Key file only":
                    password = self._ask_text("Unlock KeePass database",
                                              "Enter the password you use to open this file in KeePassXC.",
                                              password=True)
                    if password is None:
                        return
                if self.vault:
                    self._run(lambda: keepass_preview(raw, password, key_file), self._import_preview)
                return
            if format_ == "Generic CSV":
                columns = transfer.csv_columns(raw)
                suggested = transfer.suggest_csv_mapping(columns)
                form = FormDialog("Map CSV columns", self)
                next_button = form.buttons.button(QDialogButtonBox.StandardButton.Save)
                next_button.setText("Preview import")
                combos = {}
                for field, label in transfer.CSV_LABELS.items():
                    combo = QComboBox()
                    combo.setAccessibleName(label)
                    combo.addItem("Omit", None)
                    for column in columns:
                        combo.addItem(column, column)
                        if column == suggested.get(field):
                            combo.setCurrentIndex(combo.count() - 1)
                    combos[field] = combo
                    form.form.addRow(label, combo)

                def check_mapping():
                    selected = [combo.currentData() for combo in combos.values() if combo.currentIndex() > 0]
                    next_button.setEnabled(
                        combos["title"].currentIndex() > 0 and len(selected) == len(set(selected)))

                for combo in combos.values():
                    combo.currentIndexChanged.connect(check_mapping)
                check_mapping()
                form.finish()
                accepted = self._dialog(form)
                mapping = {field: combo.currentData() for field, combo in combos.items()
                           if combo.currentData() is not None}
                form.deleteLater()
                if accepted:
                    self._import_preview(transfer.csv_preview(raw, mapping))
                return
            reader = {"MasterCrypt portable JSON": transfer.portable_preview,
                      "Bitwarden JSON": transfer.bitwarden_preview,
                      "Proton Pass JSON or ZIP": transfer.proton_preview,
                      "1Password 1PUX": transfer.onepassword_preview}[format_]
            encrypted = (format_ == "MasterCrypt portable JSON" or
                         format_ == "Bitwarden JSON" and storage.parse_json(raw).get("encrypted") is True
                         or format_ == "Proton Pass JSON or ZIP" and transfer.proton_encrypted(raw))
            password = self._ask_text("Unlock import", "Export password", password=True) if encrypted else ""
            if password is not None and self.vault:
                self._run(lambda: reader(raw, password), self._import_preview)
        except (OSError, ValueError, transfer.csv.Error) as exc:
            self.error(exc)

    def _import_preview(self, preview):
        options = {"Skip duplicates": "skip", "Keep both": "keep", "Replace matching entries": "replace"}
        selection = self._choose("Import duplicates", "If a saved entry matches this import", list(options))
        if selection is None or not self.vault:
            return
        policy = options[selection]
        counts = transfer.commit_preview(self.vault, preview, policy, apply=False)
        labels = {"imported": "New entries", "replaced": "Entries to replace",
                  "passwords_replaced": "Passwords to replace", "unchanged": "Already up to date",
                  "skipped": "Duplicates skipped",
                  "ambiguous": "Conflicting matches skipped", "failed": "Failed rows",
                  "unsupported": "Unsupported entries"}
        summary = "\n".join(f"{labels[key]}: {value}" for key, value in counts.items()
                            if value or key in {"imported", "replaced", "passwords_replaced"})
        omissions = "\n".join(sorted(preview.omissions))
        titles = "\n".join(entry.title[:120] for entry in preview.entries[:8])
        if self._confirm("Import preview", f"Destination {self.vault.path.name}\n\n{summary}\n\n"
                         f"{titles}\n\n{omissions}"):
            if not (counts["imported"] or counts["replaced"]):
                self.statusBar().showMessage("No entries to import", 4000)
            elif self._change(lambda: transfer.commit_preview(self.vault, preview, policy)):
                self.statusBar().showMessage(f"Imported {counts['imported']} · Replaced {counts['replaced']}", 5000)

    def export_records(self):
        def export(vault, _):
            format_ = self._choose("Export", "Output format", ["Encrypted portable JSON", "Plaintext CSV"])
            if not format_ or self.vault is not vault:
                return
            selected = None
            entry = self.selected_entry()
            if entry:
                scope = self._choose("Export", "Scope", ["All active entries", "Selected entry"])
                if not scope:
                    return
                if scope == "Selected entry":
                    selected = [entry.id]
            if format_ == "Encrypted portable JSON":
                password = self._ask_text("Export password", "Choose an independent export password", password=True)
                if not password or password != self._ask_text("Export password", "Repeat export password", password=True):
                    return
                if not self._confirm("Portable export", "This format includes active entries and folders. "
                                     "Entry history, trash and browser settings are omitted. Continue?"):
                    return
                perform = lambda path: transfer.portable_export(vault, path, password, selected)
                suggested = "MasterCrypt.json"
            else:
                form = FormDialog("CSV fields", self)
                from PySide6.QtWidgets import QCheckBox
                checks = {name: QCheckBox(label) for name, label in transfer.CSV_LABELS.items()}
                for checkbox in checks.values():
                    checkbox.setChecked(True)
                    form.form.addRow(checkbox)
                form.finish()
                accepted = self._dialog(form)
                fields = [name for name, widget in checks.items() if widget.isChecked()]
                form.deleteLater()
                if not accepted or not fields:
                    return
                omitted = ", ".join(label for name, label in transfer.CSV_LABELS.items() if name not in fields) or "None"
                if not self._confirm("Confirm plaintext export", "Anyone who can read this file can see "
                                     "its contents. Deletion may leave copies. Spreadsheet formulas may "
                                     "run if opened as a spreadsheet. Entry history, custom fields and "
                                     f"attachments are omitted. Unchecked columns: {omitted}"):
                    return
                perform = lambda path: transfer.csv_export(vault, path, fields, selected)
                suggested = "MasterCrypt.csv"
            name, _ = QFileDialog.getSaveFileName(self, "Export", suggested)
            if name and self.vault is vault:
                try:
                    perform(Path(name))
                except (OSError, ValueError, crypto.CryptoError) as exc:
                    self.error(exc)
                    return
                self.statusBar().showMessage("Export saved", 4000)

        self._authorize("Export records", export)

