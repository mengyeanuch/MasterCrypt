"""Dialogs for vault creation, credential editing, generation, and settings."""

from __future__ import annotations
import re
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QButtonGroup, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QHBoxLayout,
    QLabel, QLineEdit, QMessageBox, QPushButton, QRadioButton, QSlider, QTextEdit,
    QToolButton, QVBoxLayout,
)

from password_generator import character_pools, generate_passphrase, generate_password
from password_policy import (
    MIN_MASTER_PASSWORD_LENGTH, RECOMMENDED_MASTER_PASSWORD_LENGTH, validate_master_password,
)
import storage
from vault import Entry


def password_field(placeholder: str = "") -> QLineEdit:
    field = QLineEdit()
    field.setEchoMode(QLineEdit.EchoMode.Password)
    field.setPlaceholderText(placeholder)
    eye = field.addAction(_icon("eye"), QLineEdit.ActionPosition.TrailingPosition)
    eye.setCheckable(True)
    eye.setText("Show password")

    def reveal(visible):
        field.setEchoMode(QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password)
        eye.setIcon(_icon("eye-off" if visible else "eye"))
        eye.setText("Hide password" if visible else "Show password")

    eye.toggled.connect(reveal)
    field.reveal_action = eye
    for control in field.findChildren(QToolButton):
        if control.defaultAction() is eye:
            control.setFocusPolicy(Qt.FocusPolicy.TabFocus)
    return field


def _icon(name):
    return QIcon(str(Path(__file__).parent / "icons" / f"{name}.svg"))


class FormDialog(QDialog):
    def __init__(self, title: str, parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(440)
        self.layout = QVBoxLayout(self)
        self.layout.setContentsMargins(28, 26, 28, 24)
        self.layout.setSpacing(14)
        heading = QLabel(title)
        heading.setObjectName("heading")
        self.layout.addWidget(heading)
        self.form = QFormLayout()
        self.form.setSpacing(12)
        self.layout.addLayout(self.form)
        self.buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        self.buttons.button(QDialogButtonBox.StandardButton.Save).setObjectName("primary")

    def finish(self) -> None:
        self.layout.addWidget(self.buttons)

    def clear_sensitive(self) -> None:
        for field in self.findChildren(QLineEdit):
            if hasattr(field, "reveal_action"):
                field.reveal_action.setChecked(False)
            field.clear()
        for field in self.findChildren(QTextEdit):
            field.clear()

    def error(self, message: str) -> None:
        QMessageBox.warning(self, "Check your input", message)


class CreateVaultDialog(FormDialog):
    def __init__(self, parent=None):
        super().__init__("Create a vault", parent)
        note = QLabel(
            f"Choose a strong, unique master password ({MIN_MASTER_PASSWORD_LENGTH}+ characters; "
            f"{RECOMMENDED_MASTER_PASSWORD_LENGTH}+ or a passphrase is recommended). "
            "There is no password reset.\n"
            "Keep an encrypted backup of your vault file.\n"
            "The vault locks after 2 minutes idle. Optionally set a PIN for session locks."
        )
        note.setWordWrap(True)
        self.layout.insertWidget(1, note)
        self.password = password_field("A long passphrase is a good choice")
        self.confirm = password_field("Enter it again")
        self.pin = password_field("Optional 6–12 digit PIN")
        self.confirm_pin = password_field("Re-enter PIN")
        self.form.addRow("Master password", self.password)
        self.form.addRow("Confirm password", self.confirm)
        self.form.addRow("Session PIN (optional)", self.pin)
        self.form.addRow("Confirm PIN", self.confirm_pin)
        self.finish()

    def accept(self) -> None:
        pin = self.pin.text()
        password = self.password.text()
        try:
            validate_master_password(password)
        except ValueError as exc:
            self.error(str(exc))
            return
        if password != self.confirm.text():
            self.error("The passwords do not match.")
        elif pin or self.confirm_pin.text():
            if not re.fullmatch(r"[0-9]{6,12}", pin):
                self.error("Use 6–12 digits for the app PIN, or leave it blank.")
            elif pin != self.confirm_pin.text():
                self.error("The PINs do not match.")
            else:
                super().accept()
        else:
            super().accept()


class GeneratorDialog(FormDialog):
    def __init__(self, parent=None, *, copy_password=None, standalone=False):
        super().__init__("Generate a password", parent)
        self.length = QSlider(Qt.Orientation.Horizontal)
        self.length.setRange(12, 64)
        self.length.setValue(20)
        self.length.setAccessibleName("Password length")
        length_row = QHBoxLayout()
        length_row.addWidget(QLabel("12"))
        length_row.addWidget(self.length, 1)
        length_row.addWidget(QLabel("64"))
        self.length_label = QLabel("Length · 20 characters")
        self.classes = {}
        options = QHBoxLayout()
        for key, label in (("lowercase", "a–z"), ("uppercase", "A–Z"),
                           ("digits", "0–9"), ("symbols", "Symbols")):
            field = QCheckBox(label)
            field.setAccessibleName(key.capitalize())
            field.setChecked(True)
            self.classes[key] = field
            options.addWidget(field)
        self.output = QLineEdit()
        self.output.setReadOnly(True)
        output_row = QHBoxLayout()
        output_row.addWidget(self.output, 1)
        self.copy = QPushButton("Copy")
        self.copy.setObjectName("quiet")
        if copy_password is not None:
            def copy():
                copy_password(self.output.text())
                self.copy.setText("Copied")

            self.copy.clicked.connect(copy)
            output_row.addWidget(self.copy)
        self.form.addRow(output_row)
        self.form.addRow(self.length_label)
        self.form.addRow(length_row)
        self.form.addRow(options)
        self.extended = QCheckBox("Include extended Unicode characters")
        self.preview = QLineEdit()
        self.preview.setReadOnly(True)
        self.form.addRow(self.extended)
        self.form.addRow("Available characters", self.preview)
        wordlist = QPushButton("Generate six words from a UTF-8 word list")
        wordlist.clicked.connect(self.words)
        self.form.addRow(wordlist)
        self.hint = QLabel()
        self.hint.setWordWrap(True)
        self.hint.hide()
        self.form.addRow(self.hint)
        generate = QPushButton("Regenerate")
        generate.setObjectName("quiet")
        generate.clicked.connect(self.generate)
        self.buttons.addButton(generate, QDialogButtonBox.ButtonRole.ActionRole)
        self.use_password = self.buttons.button(QDialogButtonBox.StandardButton.Save)
        self.use_password.setText("Use password")
        self.use_password.setVisible(not standalone)
        if standalone:
            self.buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Done")
        self.length.valueChanged.connect(self.generate)
        for field in self.classes.values():
            field.toggled.connect(self.generate)
        self.extended.toggled.connect(self.generate)
        self.finish()
        self.generate()

    def generate(self) -> None:
        self.copy.setText("Copy")
        self.length_label.setText(f"Length · {self.length.value()} characters")
        try:
            options = {f"use_{key}": field.isChecked() for key, field in self.classes.items()}
            options.update(extended=self.extended.isChecked())
            self.preview.setText("".join(character_pools(**options)))
            self.output.setText(generate_password(self.length.value(), **options))
        except ValueError as exc:
            self.preview.clear()
            self.output.clear()
            self.hint.setText(str(exc))
        usable = bool(self.output.text())
        self.copy.setEnabled(usable)
        self.use_password.setEnabled(usable)
        self.hint.setVisible(not usable)

    def words(self):
        name, _ = QFileDialog.getOpenFileName(self, "Open word list", "", "Text files (*.txt)")
        if not name or not self.isVisible():
            return
        try:
            words = storage.read_bounded(Path(name)).decode("utf-8-sig").splitlines()
            self.output.setText(generate_passphrase(words))
        except (ValueError, OSError) as exc:
            self.error(str(exc))
            return
        self.copy.setEnabled(True)
        self.use_password.setEnabled(True)
        self.hint.hide()

    def accept(self) -> None:
        if self.output.text():
            super().accept()


class EntryDialog(FormDialog):
    def __init__(self, groups, entry: Entry | None = None, parent=None, *, copy_password=None):
        super().__init__("Edit credential" if entry else "Add credential", parent)
        self.copy_password = copy_password
        self.generator_rules = dict(entry.generator_rules) if entry else {}
        self.tags = list(entry.tags) if entry else []
        self.custom_fields = dict(entry.custom_fields) if entry else {}
        self.attachments = dict(entry.attachments) if entry else {}
        self.fields = {}
        title = QLineEdit(entry.title if entry else "")
        self.fields["title"] = title
        self.favorite = QPushButton()
        self.favorite.setObjectName("quiet")
        self.favorite.setCheckable(True)
        self.favorite.setFixedSize(34, 34)
        self.favorite.setAccessibleName("Favorite")
        self.favorite.setToolTip("Add to Favorites")
        self.favorite.setIcon(_icon("star"))
        self.favorite.toggled.connect(self._favorite_changed)
        self.favorite.setChecked(entry.favorite if entry else False)
        title_row = QHBoxLayout()
        title_row.setSpacing(6)
        title_row.addWidget(title, 1)
        title_row.addWidget(self.favorite)
        self.form.addRow("Title", title_row)
        for key, label in (("username", "Username / email"),
                           ("password", "Password"), ("url", "Website URL")):
            field = password_field() if key == "password" else QLineEdit()
            field.setText(getattr(entry, key, ""))
            self.fields[key] = field
            if key == "password":
                row = QHBoxLayout()
                row.addWidget(field, 1)
                generate = QPushButton("Generate")
                generate.setObjectName("quiet")
                generate.clicked.connect(self.generate)
                row.addWidget(generate)
                self.form.addRow(label, row)
            else:
                self.form.addRow(label, field)
        self.group = QComboBox()
        self.group.addItem("Ungrouped", None)
        lookup = {group.id: group for group in groups}

        def group_path(group):
            names = [group.name]
            while group.parent_id:
                group = lookup[group.parent_id]
                names.append(group.name)
            return " / ".join(reversed(names))

        for group in sorted(groups, key=lambda group: group_path(group).casefold()):
            self.group.addItem(group_path(group), group.id)
        if entry:
            self.group.setCurrentIndex(max(0, self.group.findData(entry.group_id)))
        self.form.addRow("Group", self.group)
        self.notes = QTextEdit()
        self.notes.setAcceptRichText(False)
        self.notes.setPlainText(entry.notes if entry else "")
        self.notes.setMaximumHeight(110)
        self.form.addRow("Notes", self.notes)
        self.finish()
        self._favorite_changed(self.favorite.isChecked())

    def _favorite_changed(self, checked):
        self.favorite.setIcon(_icon("star-filled" if checked else "star"))
        self.favorite.setToolTip("Remove from Favorites" if checked else "Add to Favorites")

    def clear_sensitive(self):
        super().clear_sensitive()
        self.attachments.clear()
        self.generator_rules.clear()

    def generate(self) -> None:
        dialog = GeneratorDialog(self, copy_password=self.copy_password)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.fields["password"].setText(dialog.output.text())
        dialog.clear_sensitive()
        dialog.deleteLater()

    def values(self) -> dict:
        return {**{name: field.text() for name, field in self.fields.items()},
                "notes": self.notes.toPlainText(), "group_id": self.group.currentData(),
                "favorite": self.favorite.isChecked(),
                "tags": list(self.tags),
                "custom_fields": dict(self.custom_fields),
                "attachments": self.attachments.copy(), "generator_rules": self.generator_rules.copy()}

    def accept(self) -> None:
        if not self.fields["title"].text().strip():
            self.error("Give this credential a title.")
        else:
            try:
                Entry.from_dict(Entry(**self.values()).to_dict())
            except ValueError:
                self.error("Check the credential fields and try again.")
            else:
                super().accept()


class SecurityDialog(FormDialog):
    def __init__(self, minutes, session, parent=None, *, hello_status=(True, "Ready"),
                 remembered=False):
        super().__init__("Security settings", parent)
        self.setMinimumWidth(530)
        self.form.addRow(QLabel("Lock after inactivity"))
        durations = QHBoxLayout()
        self.timeout_group = QButtonGroup(self)
        for value in (1, 2, 5, 10, 15):
            option = QPushButton(f"{value} min")
            option.setCheckable(True)
            option.setObjectName("duration")
            option.setChecked(minutes == value)
            self.timeout_group.addButton(option, value)
            durations.addWidget(option)
        self.form.addRow(durations)
        self.form.addRow(QLabel("Quick unlock"))
        methods = QHBoxLayout()
        self.methods = QButtonGroup(self)
        self.off = QRadioButton("Off")
        self.pin_enabled = QRadioButton("MasterCrypt PIN")
        self.hello = QRadioButton("Windows Hello")
        for option in (self.off, self.pin_enabled, self.hello):
            self.methods.addButton(option)
            methods.addWidget(option)
        self.form.addRow(methods)
        self.hello.setEnabled(hello_status[0])
        if not hello_status[0]:
            self.hello.setToolTip(hello_status[1])
        self.initial_method = ("pin" if session.pin_enabled else
                               "hello" if remembered or session.hello_enabled else "off")
        {"pin": self.pin_enabled, "hello": self.hello, "off": self.off}[self.initial_method].setChecked(True)
        self.remembered = remembered
        self.pin = password_field("6–12 digits")
        self.confirm_pin = password_field("Re-enter PIN")
        self.form.addRow("New PIN", self.pin)
        self.form.addRow("Confirm PIN", self.confirm_pin)
        self.hello_duration = QComboBox()
        self.hello_duration.addItem("This session only", False)
        self.hello_duration.addItem("Remember on this Windows account", True)
        self.hello_duration.setCurrentIndex(int(remembered))
        self.form.addRow("Windows Hello duration", self.hello_duration)
        self.risk = QLabel()
        self.risk.setWordWrap(True)
        self.form.addRow(self.risk)
        self.consent = QCheckBox("I understand and accept the risk (required)")
        self.form.addRow(self.consent)
        self.master = password_field("Enter your master password")
        self.form.addRow("Master password", self.master)
        change = QPushButton("Change master password")
        change.setObjectName("quiet")
        change.clicked.connect(lambda: self.done(2))
        self.form.addRow(change)
        self.methods.buttonToggled.connect(self._update_fields)
        self.hello_duration.currentIndexChanged.connect(self._update_fields)
        self._update_fields()
        self.finish()

    @property
    def method(self):
        if self.pin_enabled.isChecked():
            return "pin"
        return "hello" if self.hello.isChecked() else "off"

    @property
    def persistent(self):
        return self.method == "hello" and bool(self.hello_duration.currentData())

    def _update_fields(self, *_):
        pin = self.method == "pin"
        hello = self.method == "hello"
        for field in (self.pin, self.confirm_pin):
            self.form.setRowVisible(field, pin)
        self.form.setRowVisible(self.hello_duration, hello)
        self.form.setRowVisible(self.risk, pin or hello)
        self.form.setRowVisible(self.consent, pin or hello)
        if not pin:
            self.pin.clear()
            self.confirm_pin.clear()
        self.consent.setChecked(False)
        if pin:
            if self.initial_method == "pin":
                self.pin.setPlaceholderText("Leave blank to keep your current PIN")
            self.risk.setText("The PIN expires when you close or fully lock the vault. "
                              "A short PIN can be guessed if protected memory is captured.")
        elif self.persistent:
            self.risk.setText("Windows protects the saved key for this account. Software running "
                              "as this user may access it without the app’s Windows Hello prompt.")
        else:
            self.risk.setText("Windows Hello verifies your identity. The vault key remains in "
                              "protected app memory until you close or fully lock the vault.")

    def accept(self):
        if self.method != "off" and not self.consent.isChecked():
            self.error("Accepting the risk is required to use quick unlock.")
        elif self.method == "pin" and (self.initial_method != "pin" or self.pin.text()
                                      or self.confirm_pin.text()) and (
                not re.fullmatch(r"[0-9]{6,12}", self.pin.text())):
            self.error("Use 6–12 digits for the app PIN.")
        elif self.method == "pin" and self.pin.text() != self.confirm_pin.text():
            self.error("The PINs do not match.")
        elif not self.master.text():
            self.error("Confirm your master password.")
        else:
            super().accept()


class ChangePasswordDialog(FormDialog):
    def __init__(self, parent=None):
        super().__init__("Change master password", parent)
        self.current = password_field()
        self.new = password_field()
        self.confirm = password_field()
        self.form.addRow("Current password", self.current)
        self.form.addRow("New password", self.new)
        self.form.addRow("Confirm new password", self.confirm)
        notice = QLabel(f"Use at least {MIN_MASTER_PASSWORD_LENGTH} characters "
                        f"({RECOMMENDED_MASTER_PASSWORD_LENGTH}+ or a passphrase is recommended). "
                        "This resets quick unlock. Existing backups keep their original password.")
        notice.setWordWrap(True)
        self.form.addRow(notice)
        self.finish()

    def accept(self):
        if not self.current.text() or not self.new.text():
            self.error("Enter your current and new passwords.")
        elif self.new.text() != self.confirm.text():
            self.error("The new passwords do not match.")
        elif self.current.text() == self.new.text():
            self.error("Choose a different master password.")
        else:
            try:
                validate_master_password(self.new.text())
            except ValueError as exc:
                self.error(str(exc))
            else:
                super().accept()


class PasswordPromptDialog(FormDialog):
    def __init__(self, title, label, parent=None):
        super().__init__(title, parent)
        self.password = password_field()
        self.password.setAccessibleName(label)
        self.form.addRow(label, self.password)
        self.finish()

    def accept(self):
        if not self.password.text():
            self.error("Enter a value to continue.")
        else:
            super().accept()
