import os
from dataclasses import dataclass
from pathlib import Path


def _positiveFloat(name: str, defaultValue: float) -> float:
    value = float(os.getenv(name, str(defaultValue)))
    if value <= 0:
        raise ValueError(f"{name} must be positive")
    return value


def _positiveInt(name: str, defaultValue: int) -> int:
    value = int(os.getenv(name, str(defaultValue)))
    if value <= 0:
        raise ValueError(f"{name} must be positive")
    return value


@dataclass(frozen=True)
class WorkerSettings:
    pollInterval: float = 5.0
    maxRetries: int = 3
    batchSize: int = 1
    staleJobAfter: float = 300.0
    heartbeatInterval: float = 30.0
    maxFileBytes: int = 25 * 1024 * 1024
    ocrDpi: int = 200
    ocrLanguage: str = "eng"
    nerModel: str = "en_core_web_sm"
    tempDirectory: Path = Path("/tmp/doc-scaner")

    @property
    def maxAttempts(self) -> int:
        """Total attempts, including the initial attempt."""
        return self.maxRetries + 1

    @classmethod
    def fromEnvironment(cls) -> "WorkerSettings":
        staleAfter = _positiveFloat("SCAN_WORKER_STALE_AFTER", 300.0)
        heartbeatEvery = _positiveFloat("SCAN_WORKER_HEARTBEAT_INTERVAL", 30.0)
        if heartbeatEvery >= staleAfter:
            raise ValueError("SCAN_WORKER_HEARTBEAT_INTERVAL must be below stale timeout")
        return cls(
            pollInterval=_positiveFloat("SCAN_WORKER_POLL_INTERVAL", 5.0),
            maxRetries=_positiveInt("SCAN_WORKER_MAX_RETRIES", 3),
            batchSize=_positiveInt("SCAN_WORKER_BATCH_SIZE", 1),
            staleJobAfter=staleAfter,
            heartbeatInterval=heartbeatEvery,
            maxFileBytes=_positiveInt("SCAN_WORKER_MAX_FILE_BYTES", 25 * 1024 * 1024),
            ocrDpi=_positiveInt("SCAN_OCR_DPI", 200),
            ocrLanguage=os.getenv("SCAN_OCR_LANG", "eng"),
            nerModel=os.getenv("SCAN_NER_MODEL", "en_core_web_sm"),
            tempDirectory=Path(os.getenv("SCAN_TEMP_DIR", "/tmp/doc-scaner")),
        )
