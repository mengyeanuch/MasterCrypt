"""Application entry point.

Run with:  python src/main.py
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allow running as a plain script (python src/main.py) without installing.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ui.main_window import run  # noqa: E402


def main() -> int:
    return run(sys.argv)


if __name__ == "__main__":
    raise SystemExit(main())
