"""Compatibility launcher for the worker's original repository location."""

import sys
from pathlib import Path

backendDirectory = Path(__file__).resolve().parents[1] / "backend"
if str(backendDirectory) not in sys.path:
    sys.path.insert(0, str(backendDirectory))

from app.worker.scan_worker import main  # noqa: E402


if __name__ == "__main__":
    main()
