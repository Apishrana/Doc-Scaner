import json
import logging
from datetime import UTC, datetime


class JsonLogFormatter(logging.Formatter):
    _fields = (
        "worker_id",
        "job_id",
        "document_id",
        "stage",
        "duration_ms",
        "attempt_count",
        "max_attempts",
        "error_type",
        "job_status",
        "failed_count",
        "recovered_count",
        "database_code",
        "database_message",
    )

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for fieldName in self._fields:
            value = getattr(record, fieldName, None)
            if value is not None:
                entry[fieldName] = value
        return json.dumps(entry, separators=(",", ":"), ensure_ascii=True)


def configureLogging() -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonLogFormatter())
    rootLogger = logging.getLogger()
    rootLogger.handlers.clear()
    rootLogger.addHandler(handler)
    rootLogger.setLevel(logging.INFO)
