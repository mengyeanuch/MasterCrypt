"""Minimal main window placeholder.

Purpose: prove the GUI stack imports and starts. Replace the body as features
land (Day 8 in the plan). Keep presentation here; keep logic in ``vault``.
"""

from __future__ import annotations

from PySide6.QtWidgets import QApplication, QLabel, QMainWindow


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("MasterCrypt")
        self.resize(900, 600)
        self.setCentralWidget(QLabel("MasterCrypt - UI not implemented yet"))


def run(argv: list[str] | None = None) -> int:
    app = QApplication(argv or [])
    window = MainWindow()
    window.show()
    return app.exec()
