from pathlib import Path

from PySide6.QtCore import QRect, QSize, Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter
from PySide6.QtWidgets import QStyle, QStyledItemDelegate


class CredentialDelegate(QStyledItemDelegate):
    def sizeHint(self, option, index):
        return QSize(220, 46)

    def paint(self, painter, option, index):
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = option.rect.adjusted(4, 2, -4, -2)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = bool(option.state & QStyle.StateFlag.State_MouseOver)
        if selected or hovered:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#e9e9eb" if selected else "#f5f5f6"))
            painter.drawRoundedRect(rect, 5, 5)
        title, username, favorite = index.data(Qt.ItemDataRole.UserRole + 1)
        font = QFont(option.font)
        font.setPointSize(10)
        font.setWeight(QFont.Weight.DemiBold)
        text_rect = rect.adjusted(10, 4, -28, -21) if username else rect.adjusted(10, 0, -28, 0)
        painter.setFont(font)
        painter.setPen(QColor("#111111"))
        painter.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter,
                         painter.fontMetrics().elidedText(title, Qt.TextElideMode.ElideRight, text_rect.width()))
        text_rect = rect.adjusted(10, 22, -28, -3)
        font.setPointSize(9)
        font.setWeight(QFont.Weight.Normal)
        painter.setFont(font)
        painter.setPen(QColor("#6e6e73"))
        painter.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter,
                         painter.fontMetrics().elidedText(username, Qt.TextElideMode.ElideRight, text_rect.width()))
        if favorite:
            star_rect = QRect(rect.right() - 24, rect.center().y() - 7, 14, 14)
            QIcon(str(Path(__file__).parent / "icons" / "star-filled.svg")).paint(painter, star_rect)
        painter.restore()
