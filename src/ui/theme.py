from pathlib import Path

STYLE = """
QWidget { font-family: 'Segoe UI'; font-size: 13px; color: #292334; }
QMainWindow, QDialog, QStackedWidget { background: #ffffff; }
QLabel { background: transparent; }
QLabel#brand { font-size: 16px; font-weight: 700; color: #30213e; }
QLabel#brandMark { background: #482663; color: #ffffff; border-radius: 6px; font-size: 23px; padding: 1px 8px; }
QLabel#heading { font-size: 24px; font-weight: 600; color: #2d1949; }
QLabel#muted { color: #81788e; }
QLabel#eyebrow { color: #8b8198; font-size: 11px; font-weight: 600; }
QLabel#listHeading { color: #302139; font-size: 21px; font-weight: 600; }
QLabel#fieldLabel { color: #776a82; font-size: 12px; font-weight: 500; }
QLabel#breadcrumb { color: #684880; font-size: 12px; font-weight: 500; }
QLabel#detailAvatar, QLabel#emptyMark { background: #f0e8f7; color: #57316f; font-size: 25px; font-weight: 600; border-radius: 7px; padding: 4px; }
QFrame#header { background: #ffffff; border-bottom: 1px solid #eae3ef; }
QFrame#fieldRow { border: none; border-bottom: 1px solid #eae3ef; }
QFrame#divider { background: #e8e0ee; border: none; }
QWidget#sidebar { background: #f7f4fa; }
QWidget#detailCard, QWidget#unlockCard { background: #ffffff;
    border: 1px solid #ede8f3; border-radius: 16px; }
QWidget#lockedPage { background: #ffffff; }
QWidget#vaultStory { background: #30203f; }
QLabel#storyBrand { color: #ffffff; font-size: 17px; font-weight: 600; }
QLabel#storyHeading { color: #ffffff; font-size: 31px; font-weight: 600; }
QLabel#storyMuted { color: #cec0dd; font-size: 13px; }
QLabel#storyFootnote { color: #b7a3ca; font-size: 10px; }
QPushButton, QToolButton { background: #ffffff; color: #51366f; border: 1px solid #e6dfed;
    border-radius: 6px; padding: 9px 13px; font-weight: 500; }
QPushButton:hover, QToolButton:hover { background: #f3edf9; border-color: #bba8d3; }
QPushButton:pressed { background: #e9def5; }
QPushButton:disabled { color: #b7afc0; border-color: #eeeaf2; }
QPushButton#primary, QToolButton#primary { background: #482663; color: #ffffff; border: 1px solid #482663; }
QPushButton#primary:hover, QToolButton#primary:hover { background: #573381; }
QPushButton#primary:disabled { background: #b8a9c9; border-color: #b8a9c9; }
QPushButton#quiet, QToolButton#quiet { background: transparent; border: 1px solid transparent;
    padding: 6px 7px; color: #573371; }
QPushButton#quiet:hover, QToolButton#quiet:hover, QPushButton#quiet:checked { background: #f1eaf8; }
QPushButton#iconAction { background: transparent; border: 1px solid transparent; padding: 4px; }
QPushButton#iconAction:hover, QPushButton#iconAction:focus { background: #eee5f7; border-color: #d9cbe5; }
QPushButton#duration { background: #f7f3fb; border-color: #eee5f6; padding: 8px 10px; }
QPushButton#duration:checked { background: #482663; border-color: #482663; color: white; }
QPushButton#duration:focus { border-color: #a885c6; }
QSlider { background: transparent; border: none; }
QSlider::groove:horizontal { height: 5px; background: #e9def2; border-radius: 2px; }
QSlider::handle:horizontal { background: #482663; width: 14px; height: 14px;
    border-radius: 7px; margin: -5px 0; }
QSlider::handle:horizontal:focus { background: #79529a; }
QComboBox::drop-down { width: 24px; border: none; }
QComboBox::down-arrow { image: url('__ICONS__/chevron-down.svg'); width: 12px; height: 12px; }
QPushButton#quiet:disabled, QToolButton#quiet:disabled { color: #b4aabd; }
QPushButton#navAction, QToolButton#navAction { background: transparent; border: none;
    text-align: left; padding: 9px 12px; color: #51415f; }
QPushButton#navAction:hover, QToolButton#navAction:hover { background: #ede6f4; }
QToolButton::menu-indicator { width: 0; }
QLineEdit, QTextEdit, QComboBox, QSpinBox { background: #fcfbfe; color: #30253e;
    border: 1px solid #e7e1ed; border-radius: 8px; padding: 10px;
    selection-background-color: #e6d9f4; selection-color: #35204f; }
QLineEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus { border: 1px solid #8965ad; }
QLineEdit:read-only, QTextEdit:read-only { background: #faf8fd; }
QLineEdit#detailValue { background: transparent; border: none; border-radius: 0; padding: 4px 0; font-size: 14px; }
QTextEdit#detailNotes { background: transparent; border: none; padding: 7px 0; color: #81748b; font-size: 13px; }
QListWidget, QTreeWidget { background: #ffffff; border: none; outline: none; padding: 0; }
QTreeWidget { background: transparent; }
QTreeWidget::branch { background: transparent; }
QTreeWidget::branch:selected { background: #f7f4fa; }
QTreeWidget::branch:has-children:closed { image: url('__ICONS__/chevron-right.svg'); }
QTreeWidget::branch:has-children:open { image: url('__ICONS__/chevron-down.svg'); }
QTreeWidget::item { padding: 7px 4px; margin: 1px 0; border-radius: 5px; }
QListWidget::item:hover, QTreeWidget::item:hover { background: #f5f0fa; }
QListWidget::item:selected, QTreeWidget::item:selected { background: #eee5f7; color: #422465; }
QStatusBar { background: #f9f6fc; color: #8b7c96; font-size: 11px; padding: 3px 16px; border-top: 1px solid #eae3ef; }
QSplitter::handle { background: #eae3ef; }
QCheckBox { spacing: 8px; padding: 3px 0; }
QCheckBox::indicator { width: 16px; height: 16px; border: 1px solid #c6b6d7; border-radius: 4px; background: #ffffff; }
QCheckBox::indicator:checked { background: #59367c; border-color: #59367c; image: url('__ICONS__/check.svg'); }
QMenu { background: #ffffff; border: 1px solid #e4daed; border-radius: 7px; padding: 5px; }
QMenu::item { padding: 9px 24px 9px 12px; border-radius: 4px; }
QMenu::item:selected { background: #eee5f7; color: #422465; }
QMenu::item:disabled { color: #b8adbf; }
QMenu::separator { height: 1px; background: #eee7f4; margin: 5px 6px; }
QScrollBar:vertical { background: transparent; width: 7px; margin: 0; }
QScrollBar::handle:vertical { background: #d8cce4; border-radius: 3px; min-height: 24px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: none; }
QToolTip { background: #422465; color: #ffffff; border: none; padding: 6px; }
"""

STYLE = STYLE.replace("__ICONS__", (Path(__file__).parent / "icons").resolve().as_posix())
