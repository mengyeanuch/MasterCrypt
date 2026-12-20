from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QLineEdit, QListWidget, QMenu, QPushButton,
    QSplitter, QStackedWidget, QTextEdit, QToolButton, QVBoxLayout, QWidget,
)

from ui.components import CredentialDelegate
from ui.dialogs import password_field


def label(text, name=None):
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    if name:
        widget.setObjectName(name)
    return widget


def image_label(icon_name, object_name):
    widget = label("", object_name)
    widget.setPixmap(QIcon(str(Path(__file__).parent / "icons" / f"{icon_name}.svg")).pixmap(24, 24))
    widget.setAlignment(Qt.AlignmentFlag.AlignCenter)
    return widget


def quiet_button(text, callback, *, name="quiet", tooltip=None):
    widget = QPushButton(text)
    widget.setObjectName(name)
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    widget.clicked.connect(callback)
    if tooltip:
        widget.setToolTip(tooltip)
    return widget


def menu_button(text, menu, name="quiet", tooltip=None):
    widget = QToolButton()
    if text == "⋯":
        widget.setIcon(QIcon(str(Path(__file__).parent / "icons" / "more.svg")))
    else:
        widget.setText(text)
        widget.setProperty("menuCaption", True)
    widget.setObjectName(name)
    widget.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
    widget.setMenu(menu)
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    if tooltip:
        widget.setToolTip(tooltip)
        widget.setAccessibleName(tooltip)
    return widget


def build_vault(self, tree_class, icon):
    self.vault_page = QWidget()
    layout = QVBoxLayout(self.vault_page)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(0)
    header = QFrame()
    header.setObjectName("header")
    top = QHBoxLayout(header)
    top.setContentsMargins(16, 10, 16, 10)
    top.setSpacing(8)
    self.brand = label("MasterCrypt", "brand")
    top.addWidget(self.brand)
    top.addSpacing(6)
    self.vault_menu = QMenu(self)
    for caption, command in (
        ("Open vault or backup…", self.open_vault), ("New vault…", self.create_vault),
        ("Import records…", self.import_records), ("Export records…", self.export_records),
        ("Back up vault…", self.backup),
    ):
        self.vault_menu.addAction(caption, command)
    self.vault_menu.addSeparator()
    self.lock_session_control = self.vault_menu.addAction(
        "Lock (PIN or master password)", self.lock_vault)
    self.full_lock_control = self.vault_menu.addAction(
        "Fully lock (master password required)", lambda: self.lock_vault(full=True))
    top.addWidget(menu_button("Vault", self.vault_menu, tooltip="Vault actions"))
    add = quiet_button("New entry", self.add_entry, name="primary", tooltip="New credential · Ctrl+N")
    add.setIcon(icon("file-add"))
    top.addWidget(add)
    top.addWidget(quiet_button("New group", self.add_group, tooltip="New group in the current folder"))
    top.addWidget(quiet_button("Generator", self.open_generator))
    self.browser_badge = quiet_button("Browser off", self.browser_settings, name="browserBadge",
                                      tooltip="Browser connection")
    self.browser_badge.setProperty("state", "off")
    top.addWidget(self.browser_badge)
    self.tools_menu = QMenu(self)
    for caption, command in (
        ("Security settings", self.security_settings),
        ("Protection and privacy", self.privacy_settings),
        ("Backup settings", self.backup_settings),
    ):
        self.tools_menu.addAction(caption, command)
    top.addWidget(menu_button("Settings", self.tools_menu, tooltip="Settings and maintenance"))
    top.addStretch()
    self.search = QLineEdit()
    self.search.setPlaceholderText("Search entries")
    self.search.setAccessibleName("Search entries")
    self.search.setClearButtonEnabled(True)
    self.search.setMaximumWidth(240)
    self.search.addAction(icon("search"), QLineEdit.ActionPosition.LeadingPosition)
    self.search.setToolTip("Search credentials · Ctrl+F")
    self.search.textChanged.connect(self.refresh_entries)
    top.addWidget(self.search, 1)
    self.lock_control = quiet_button("Lock", self.lock_vault, tooltip="Lock vault · Ctrl+L")
    self.lock_control.setIcon(icon("lock"))
    top.addWidget(self.lock_control)
    layout.addWidget(header)

    split = QSplitter()
    split.setHandleWidth(1)
    split.setChildrenCollapsible(False)
    sidebar = QWidget()
    sidebar.setObjectName("sidebar")
    sidebar.setMinimumWidth(165)
    left = QVBoxLayout(sidebar)
    left.setContentsMargins(8, 10, 8, 10)
    left.setSpacing(6)
    self.group_menu = QMenu(self)
    self.group_menu.addAction("New group…", self.add_group)
    self.group_menu.addSeparator()
    self.rename_group_action = self.group_menu.addAction("Rename group…", self.rename_group)
    self.delete_group_action = self.group_menu.addAction("Delete group…", self.delete_group)
    self.group_menu.aboutToShow.connect(self._update_group_actions)
    self.navigation = tree_class()
    self.navigation.setHeaderHidden(True)
    self.navigation.setIndentation(16)
    self.navigation.currentItemChanged.connect(self._navigate)
    self.navigation.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
    self.navigation.customContextMenuRequested.connect(self._group_context_menu)
    left.addWidget(self.navigation, 1)
    self.vault_name = label("", "muted")
    self.vault_name.setWordWrap(True)
    left.addWidget(self.vault_name)
    split.addWidget(sidebar)

    middle = QWidget()
    middle.setMinimumWidth(245)
    center = QVBoxLayout(middle)
    center.setContentsMargins(12, 12, 12, 12)
    center.setSpacing(8)
    title_row = QHBoxLayout()
    self.list_heading = label("All Items", "listHeading")
    self.list_heading.setWordWrap(True)
    title_row.addWidget(self.list_heading, 1)
    self.list_summary = label("0 items", "muted")
    title_row.addWidget(self.list_summary)
    center.addLayout(title_row)
    self.entry_list = QListWidget()
    self.entry_list.setMouseTracking(True)
    self.entry_list.setItemDelegate(CredentialDelegate(self.entry_list))
    self.entry_list.currentItemChanged.connect(self.show_entry)
    self.entry_list.itemDoubleClicked.connect(lambda *_: self.edit_entry())
    self.list_stack = QStackedWidget()
    self.list_stack.addWidget(self.entry_list)
    self.empty_label = label("No credentials here yet.", "muted")
    self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    self.empty_label.setWordWrap(True)
    self.list_stack.addWidget(self.empty_label)
    center.addWidget(self.list_stack, 1)
    split.addWidget(middle)

    self.details_stack = QStackedWidget()
    self.details_stack.setMinimumWidth(320)
    empty = QWidget()
    empty_layout = QVBoxLayout(empty)
    empty_layout.addStretch()
    empty_title = label("Select an entry to view it", "muted")
    empty_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
    empty_layout.addWidget(empty_title)
    empty_layout.addStretch()
    self.details_stack.addWidget(empty)
    content = QWidget()
    right = QVBoxLayout(content)
    right.setContentsMargins(16, 12, 16, 12)
    right.setSpacing(0)
    self.detail_group = label("", "breadcrumb")
    self.detail_group.setWordWrap(True)
    right.addWidget(self.detail_group)
    right.addSpacing(8)
    heading_row = QHBoxLayout()
    heading_row.setSpacing(6)
    self.detail_title = label("Select a credential", "heading")
    self.detail_title.setWordWrap(True)
    heading_row.addWidget(self.detail_title, 1)
    self.favorite_button = quiet_button("", self.toggle_favorite, tooltip="Add to Favorites")
    self.favorite_button.setIcon(icon("star"))
    self.favorite_button.setAccessibleName("Toggle favorite")
    heading_row.addWidget(self.favorite_button)
    self.edit_button = quiet_button("Edit", self.edit_entry)
    heading_row.addWidget(self.edit_button)
    self.entry_menu = QMenu(self)
    self.copy_url_action = self.entry_menu.addAction("Copy website URL", lambda: self.copy_field("url"))
    self.entry_menu.addAction("Open website", self.open_website)
    self.entry_menu.addAction("Save attachment", self.save_attachment)
    self.entry_menu.addSeparator()
    self.delete_entry_action = self.entry_menu.addAction("Delete credential…", self.delete_entry)
    self.entry_more = menu_button("⋯", self.entry_menu, tooltip="More credential actions")
    heading_row.addWidget(self.entry_more)
    right.addLayout(heading_row)
    right.addSpacing(8)
    self.detail_fields = {}
    self.detail_controls = [self.favorite_button, self.edit_button, self.entry_more]
    for key, title in (("username", "Username"), ("password", "Password"), ("url", "Website")):
        field_row = QFrame()
        field_row.setObjectName("fieldRow")
        field_layout = QVBoxLayout(field_row)
        field_layout.setContentsMargins(0, 9, 0, 7)
        field_layout.setSpacing(1)
        field_layout.addWidget(label(title, "fieldLabel"))
        row = QHBoxLayout()
        row.setSpacing(6)
        field = password_field() if key == "password" else QLineEdit()
        field.setObjectName("detailValue")
        field.setReadOnly(True)
        field.setCursorPosition(0)
        self.detail_fields[key] = field
        row.addWidget(field, 1)
        if key == "password":
            self.reveal = field.reveal_action
        if key == "url":
            control = quiet_button("Open", self.open_website, tooltip="Open website")
        else:
            control = quiet_button("Copy", lambda checked=False, name=key: self.copy_field(name),
                                   tooltip=f"Copy {key}")
        self.detail_controls.append(control)
        row.addWidget(control)
        field_layout.addLayout(row)
        right.addWidget(field_row)
    right.addSpacing(10)
    right.addWidget(label("Notes", "fieldLabel"))
    self.detail_notes = QTextEdit()
    self.detail_notes.setObjectName("detailNotes")
    self.detail_notes.setReadOnly(True)
    self.detail_notes.setAcceptRichText(False)
    self.detail_notes.setPlaceholderText("No notes")
    right.addWidget(self.detail_notes, 1)
    self.detail_times = label("", "muted")
    self.detail_times.setWordWrap(True)
    self.detail_times.hide()
    right.addWidget(self.detail_times)
    self.details_stack.addWidget(content)
    split.addWidget(self.details_stack)
    split.setSizes([178, 340, 530])
    split.setStretchFactor(2, 1)
    layout.addWidget(split, 1)
    self.stack.addWidget(self.vault_page)
    self.capture_status = label("Capture protection unavailable", "muted")
    self.statusBar().addPermanentWidget(self.capture_status)
    self.backup_status = label("", "muted")
    self.statusBar().addPermanentWidget(self.backup_status)
    self.browser_status = label("Browser disconnected", "muted")
    self.browser_status.hide()
    self._clear_details()


def build_locked(self, button):
    self.locked_page = QWidget()
    self.locked_page.setObjectName("lockedPage")
    page = QVBoxLayout(self.locked_page)
    page.setContentsMargins(20, 16, 20, 24)
    page.setSpacing(0)
    top = QHBoxLayout()
    self.locked_brand = label("MasterCrypt", "brand")
    top.addWidget(self.locked_brand)
    top.addStretch()
    page.addLayout(top)
    page.addStretch()
    card = QWidget()
    card.setObjectName("unlockCard")
    card.setFixedWidth(360)
    form = QVBoxLayout(card)
    form.setContentsMargins(24, 22, 24, 22)
    form.setSpacing(10)
    self.lock_heading = label("MasterCrypt", "heading")
    self.lock_heading.setWordWrap(True)
    form.addWidget(self.lock_heading)
    self.lock_label = label("", "muted")
    self.lock_label.setWordWrap(True)
    form.addWidget(self.lock_label)
    self.unlock_password = password_field("Master password")
    self.unlock_password.setAccessibleName("Master password")
    self.unlock_password.returnPressed.connect(self.unlock_master)
    form.addWidget(self.unlock_password)
    self.unlock_button = button("Unlock vault", self.unlock_master, primary=True)
    form.addWidget(self.unlock_button)
    self.unlock_pin_field = password_field("MasterCrypt PIN")
    self.unlock_pin_field.returnPressed.connect(self.unlock_pin)
    form.addWidget(self.unlock_pin_field)
    self.pin_button = button("Unlock with app PIN", self.unlock_pin)
    self.hello_button = button("Use Windows Hello", self.unlock_hello)
    form.addWidget(self.pin_button)
    form.addWidget(self.hello_button)
    self.create_vault_button = button("Create vault…", self.create_vault)
    self.open_vault_button = button("Open vault…", self.open_vault, primary=True)
    launch = QHBoxLayout()
    launch.addWidget(self.open_vault_button, 1)
    launch.addWidget(self.create_vault_button, 1)
    form.addLayout(launch)
    self.other_vaults_menu = QMenu(self)
    self.other_vaults_menu.addAction("Open another vault or backup", self.open_vault)
    self.other_vaults_menu.addAction("Create a new vault", self.create_vault)
    self.other_vaults_button = menu_button("Open a different vault", self.other_vaults_menu)
    form.addWidget(self.other_vaults_button)
    page.addWidget(card, alignment=Qt.AlignmentFlag.AlignHCenter)
    page.addStretch()
    self.stack.addWidget(self.locked_page)
