"""Command line entry point for the standalone scan worker."""

import os
import signal
import threading
import logging
from pathlib import Path

from dotenv import load_dotenv

# Must be set before importing modules that load the shared database utility.
os.environ["SCAN_WORKER_PROCESS"] = "1"
load_dotenv(Path(__file__).resolve().parents[2] / ".env")
load_dotenv()

from app.worker.config import WorkerSettings  # noqa: E402
from app.worker.logging_utils import configureLogging  # noqa: E402
from app.worker.worker_service import WorkerService  # noqa: E402
from utils.db import engine  # noqa: E402


def main() -> None:
    """Run until SIGINT or SIGTERM requests a graceful stop."""
    configureLogging()
    stopEvent = threading.Event()

    def requestStop(signum, _frame) -> None:
        logging.getLogger("privacy_scanner.worker").info(
            "shutdown requested", extra={"stage": signal.Signals(signum).name}
        )
        stopEvent.set()

    signal.signal(signal.SIGINT, requestStop)
    signal.signal(signal.SIGTERM, requestStop)
    try:
        WorkerService(WorkerSettings.fromEnvironment()).run(stopEvent)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
