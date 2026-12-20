from pathlib import Path

STYLE = """
QWidget { font-family: 'Segoe UI'; font-size: 13px; color: #171717; }
QMainWindow, QDialog, QStackedWidget { background: #ffffff; }
QLabel { background: transparent; }
QLabel#brand { font-size: 15px; font-weight: 700; color: #111111; padding: 2px 0; }
QLabel#brandMark { background: #18181b; color: #ffffff; border-radius: 6px; font-size: 22px; padding: 1px 8px; }
QLabel#heading { font-size: 20px; font-weight: 600; color: #111111; }
QLabel#muted { color: #6e6e73; }
QLabel#sectionHeading { color: #3f3f46; font-weight: 600; }
QLabel#eyebrow { color: #8a8a8f; font-size: 11px; font-weight: 600; }
QLabel#listHeading { color: #111111; font-size: 16px; font-weight: 600; }
QLabel#fieldLabel { color: #8a8a8f; font-size: 12px; font-weight: 500; }
QLabel#breadcrumb { color: #6e6e73; font-size: 12px; font-weight: 500; }
QFrame#header { background: #ffffff; border-bottom: 1px solid #e8e8ea; }
QFrame#fieldRow { border: none; border-bottom: 1px solid #efefef; }
QFrame#divider { background: #e8e8ea; border: none; }
QWidget#sidebar { background: #f7f7f8; border-right: 1px solid #ececee; }
QWidget#detailCard, QWidget#unlockCard { background: #ffffff;
    border: 1px solid #e5e5e7; border-radius: 10px; }
QWidget#lockedPage { background: #fafafa; }
QPushButton, QToolButton { background: #ffffff; color: #171717; border: 1px solid #dcdcde;
    border-radius: 6px; padding: 7px 12px; font-weight: 500; }
QPushButton:hover, QToolButton:hover { background: #f4f4f5; border-color: #c8c8cc; }
QPushButton:pressed { background: #e9e9eb; }
QPushButton:disabled { color: #a1a1a6; border-color: #eeeeef; background: #fafafa; }
QPushButton#primary, QToolButton#primary { background: #18181b; color: #ffffff; border: 1px solid #18181b; }
QPushButton#primary:hover, QToolButton#primary:hover { background: #2d2d31; border-color: #2d2d31; }
QPushButton#primary:disabled { background: #c4c4c8; border-color: #c4c4c8; color: #ffffff; }
QPushButton#quiet, QToolButton#quiet { background: transparent; border: 1px solid transparent;
    padding: 6px 9px; color: #3f3f46; }
QPushButton#quiet:hover, QToolButton#quiet:hover, QPushButton#quiet:checked { background: #f0f0f1; color: #111111; }
QPushButton#iconAction { background: transparent; border: 1px solid transparent; padding: 4px; }
QPushButton#iconAction:hover, QPushButton#iconAction:focus { background: #efeff0; border-color: #dedee0; }
QPushButton#browserBadge { background: #ffffff; border: 1px solid #e2e2e4;
    padding: 6px 10px; color: #8a8a8f; }
QPushButton#browserBadge:hover { background: #f4f4f5; border-color: #cfcfd2; }
QPushButton#browserBadge[state="connected"] { color: #15803d; border-color: #cfe8d5; background: #f4faf5; }
QPushButton#browserBadge[state="paired"], QPushButton#browserBadge[state="locked"] { color: #3f3f46; }
QPushButton#browserBadge[state="waiting"] { color: #a16207; border-color: #eadfc4; background: #fdfaf2; }
QPushButton#duration { background: #f7f7f8; border-color: #e5e5e7; padding: 8px 10px; }
QPushButton#duration:checked { background: #18181b; border-color: #18181b; color: #ffffff; }
QPushButton#duration:focus { border-color: #18181b; }
QSlider { background: transparent; border: none; }
QSlider::groove:horizontal { height: 4px; background: #e5e5e7; border-radius: 2px; }
QSlider::handle:horizontal { background: #18181b; width: 14px; height: 14px;
    border-radius: 7px; margin: -5px 0; }
QSlider::handle:horizontal:focus { background: #3f3f46; }
QComboBox::drop-down { width: 24px; border: none; }
QComboBox::down-arrow { image: url('__ICONS__/chevron-down.svg'); width: 12px; height: 12px; }
QPushButton#quiet:disabled, QToolButton#quiet:disabled { color: #b0b0b5; }
QPushButton#navAction, QToolButton#navAction { background: transparent; border: none;
    text-align: left; padding: 8px 12px; color: #3f3f46; }
QPushButton#navAction:hover, QToolButton#navAction:hover { background: #efeff0; }
QToolButton::menu-indicator { width: 0; }
QFrame#header QPushButton, QFrame#header QToolButton { padding: 6px 9px; }
QFrame#header QLineEdit { padding: 6px 8px; }
QWidget QToolButton[menuCaption="true"] { padding-right: 21px; }
QToolButton[menuCaption="true"]::menu-indicator {
    image: url('__ICONS__/chevron-down.svg'); width: 10px; height: 10px;
    subcontrol-origin: padding; subcontrol-position: center right; right: 6px;
}
QLineEdit, QTextEdit, QComboBox, QSpinBox { background: #ffffff; color: #171717;
    border: 1px solid #dcdcde; border-radius: 6px; padding: 9px 10px;
    selection-background-color: #dcdce0; selection-color: #111111; }
QLineEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus { border: 1px solid #18181b; }
QLineEdit:read-only, QTextEdit:read-only { background: #fafafa; }
QLineEdit#detailValue { background: transparent; border: none; border-radius: 0; padding: 4px 0; font-size: 14px; }
QTextEdit#detailNotes { background: transparent; border: none; padding: 6px 0; color: #6e6e73; font-size: 13px; }
QListWidget, QTreeWidget { background: #ffffff; border: none; outline: none; padding: 0; }
QTreeWidget { background: transparent; show-decoration-selected: 0; }
QTreeWidget::branch { background: transparent; border: none; }
QTreeWidget::branch:selected, QTreeWidget::branch:hover { background: transparent; }
QTreeWidget::branch:has-children:closed { image: url('__ICONS__/chevron-right.svg'); }
QTreeWidget::branch:has-children:open { image: url('__ICONS__/chevron-down.svg'); }
QTreeWidget::item { padding: 6px 4px; margin: 1px 0; border-radius: 5px; color: #27272a; }
QListWidget::item:hover, QTreeWidget::item:hover { background: #f4f4f5; }
QListWidget::item:selected, QTreeWidget::item:selected { background: #e9e9eb; color: #111111; }
QStatusBar { background: #ffffff; color: #8a8a8f; font-size: 11px; padding: 2px 14px;
    border-top: 1px solid #efefef; }
QSplitter::handle { background: #ececee; }
QCheckBox { spacing: 8px; padding: 3px 0; }
QCheckBox::indicator { width: 15px; height: 15px; border: 1px solid #c4c4c8; border-radius: 3px; background: #ffffff; }
QCheckBox::indicator:checked { background: #18181b; border-color: #18181b; image: url('__ICONS__/check.svg'); }
QMenu { background: #ffffff; border: 1px solid #e2e2e4; border-radius: 7px; padding: 5px; }
QMenu::item { padding: 8px 24px 8px 12px; border-radius: 4px; }
QMenu::item:selected { background: #f0f0f1; color: #111111; }
QMenu::item:disabled { color: #b0b0b5; }
QMenu::separator { height: 1px; background: #eeeeef; margin: 5px 6px; }
QScrollBar:vertical { background: transparent; width: 7px; margin: 0; }
QScrollBar::handle:vertical { background: #d4d4d8; border-radius: 3px; min-height: 24px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: none; }
QToolTip { background: #18181b; color: #ffffff; border: none; padding: 6px; }
"""

STYLE = STYLE.replace("__ICONS__", (Path(__file__).parent / "icons").resolve().as_posix())
