from pathlib import Path

from PySide6.QtCore import QRect, QSize, Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPen
from PySide6.QtWidgets import QStyle, QStyledItemDelegate, QWidget


class CredentialDelegate(QStyledItemDelegate):
    def sizeHint(self, option, index):
        return QSize(220, 62)

    def paint(self, painter, option, index):
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = option.rect.adjusted(3, 2, -3, -2)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = bool(option.state & QStyle.StateFlag.State_MouseOver)
        if selected or hovered:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#eee7f5" if selected else "#f8f5fb"))
            painter.drawRoundedRect(rect, 6, 6)
        title, username, favorite = index.data(Qt.ItemDataRole.UserRole + 1)
        avatar = rect.adjusted(10, 12, 0, 0)
        avatar.setSize(QSize(32, 32))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor("#e9e0f2" if selected else "#f1edf5"))
        painter.drawRoundedRect(avatar, 6, 6)
        font = QFont(option.font)
        font.setPointSize(12)
        font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)
        painter.setPen(QColor("#51316c"))
        painter.drawText(avatar, Qt.AlignmentFlag.AlignCenter, title[:1].upper())
        text_rect = rect.adjusted(53, 9, -28, -29)
        font.setPointSize(10)
        painter.setFont(font)
        painter.setPen(QColor("#302638"))
        painter.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter,
                         painter.fontMetrics().elidedText(title, Qt.TextElideMode.ElideRight, text_rect.width()))
        text_rect = rect.adjusted(53, 30, -28, -7)
        font.setPointSize(9)
        font.setWeight(QFont.Weight.Normal)
        painter.setFont(font)
        painter.setPen(QColor("#82778d"))
        painter.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter,
                         painter.fontMetrics().elidedText(username, Qt.TextElideMode.ElideRight, text_rect.width()))
        if favorite:
            star_rect = QRect(rect.right() - 24, rect.center().y() - 7, 14, 14)
            QIcon(str(Path(__file__).parent / "icons" / "star-filled.svg")).paint(painter, star_rect)
        painter.restore()


class VaultIllustration(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumSize(180, 190)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        center = self.rect().center()
        for radius in (35, 52, 70, 88):
            painter.setPen(QPen(QColor("#695180"), 1))
            painter.setBrush(QColor("#42265f") if radius == 35 else Qt.BrushStyle.NoBrush)
            painter.drawEllipse(center, radius, radius)
        shield_rect = QRect(center.x() - 18, center.y() - 18, 36, 36)
        QIcon(str(Path(__file__).parent / "icons" / "shield-white.svg")).paint(painter, shield_rect)
