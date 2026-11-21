import logging
import os
import socket
import threading
import time
from uuid import uuid4

from sqlalchemy.exc import SQLAlchemyError

from app.worker.config import WorkerSettings
from app.worker.errors import PermanentWorkerError, RetryableWorkerError, WorkerError
from app.worker.job_processor import JobProcessor
from app.worker.job_queue import JobQueue


def _databaseErrorFields(error: SQLAlchemyError) -> dict[str, str]:
    """Return a short driver diagnostic without SQL, bound values, or credentials."""
    originalError = getattr(error, "orig", None)
    if originalError is None:
        return {}
    fields = {}
    databaseCode = getattr(originalError, "sqlstate", None) or getattr(
        originalError, "pgcode", None
    )
    if databaseCode:
        fields["database_code"] = str(databaseCode)[:32]
    message = str(originalError).splitlines()[0].strip()
    if message:
        fields["database_message"] = message[:300]
    return fields


class WorkerService:
    def __init__(
        self,
        settings: WorkerSettings,
        queue: JobQueue | None = None,
        processor: JobProcessor | None = None,
        logger: logging.Logger | None = None,
    ):
        self.settings = settings
        self.workerId = f"{socket.gethostname()}-{os.getpid()}-{uuid4().hex[:8]}"
        self.logger = logger or logging.getLogger("privacy_scanner.worker")
        self.queue = queue or JobQueue(settings)
        self.processor = processor or JobProcessor(settings)

    def run(self, stopEvent: threading.Event) -> None:
        self.logger.info("worker started", extra={"worker_id": self.workerId})
        try:
            while not stopEvent.is_set():
                try:
                    recovered, failed = self.queue.recoverAbandonedJobs()
                    if recovered or failed:
                        self.logger.warning(
                            "recovered stale scan jobs",
                            extra={
                                "worker_id": self.workerId,
                                "stage": "lease",
                                "recovered_count": recovered,
                                "failed_count": failed,
                            },
                        )
                    processedCount = 0
                    while processedCount < self.settings.batchSize and not stopEvent.is_set():
                        job = self.queue.claimNextJob(self.workerId)
                        if job is None:
                            break
                        self._processClaimedJob(job, stopEvent)
                        processedCount += 1
                except Exception as error:
                    diagnosticFields = (
                        _databaseErrorFields(error)
                        if isinstance(error, SQLAlchemyError)
                        else {}
                    )
                    self.logger.error(
                        "worker polling cycle failed",
                        extra={
                            "worker_id": self.workerId,
                            "stage": "poll",
                            "error_type": type(error).__name__,
                            **diagnosticFields,
                        },
                    )
                stopEvent.wait(self.settings.pollInterval)
        finally:
            self.logger.info("worker stopping", extra={"worker_id": self.workerId})

    def _processClaimedJob(self, job, stopEvent: threading.Event) -> None:
        startedAt = time.monotonic()
        heartbeatStop = threading.Event()
        leaseLost = threading.Event()
        heartbeatThread = threading.Thread(
            target=self._heartbeatLoop,
            args=(job.id, heartbeatStop, leaseLost),
            name=f"heartbeat-{job.id}",
            daemon=True,
        )
        heartbeatThread.start()
        logFields = {
            "worker_id": self.workerId,
            "job_id": str(job.id),
            "document_id": str(job.document_id),
            "attempt_count": job.attempt_count,
            "stage": job.task_type,
        }
        self.logger.info("scan job started", extra=logFields)
        try:
            result = self.processor.process(job.id)
            if leaseLost.is_set():
                self.logger.warning("scan job lease lost before commit", extra=logFields)
                return
            completed = self.queue.completeJob(job.id, self.workerId, result)
            if not completed:
                self.logger.warning("scan job lease lost before commit", extra=logFields)
                return
            logFields["duration_ms"] = round((time.monotonic() - startedAt) * 1000)
            self.logger.info("scan job completed", extra=logFields)
        except WorkerError as error:
            self._failClaimedJob(job, error, logFields, startedAt)
        except SQLAlchemyError as error:
            self._failClaimedJob(
                job, RetryableWorkerError("Database operation failed", "database"), logFields, startedAt, error
            )
        except Exception as error:
            self._failClaimedJob(
                job, RetryableWorkerError("Unexpected processing error", "processor"), logFields, startedAt, error
            )
        finally:
            heartbeatStop.set()
            heartbeatThread.join(timeout=self.settings.heartbeatInterval + 1)

    def _heartbeatLoop(self, jobId, stopEvent, leaseLost) -> None:
        while not stopEvent.wait(self.settings.heartbeatInterval):
            try:
                if not self.queue.heartbeat(jobId, self.workerId):
                    leaseLost.set()
                    return
            except Exception as error:
                self.logger.warning(
                    "scan job heartbeat failed",
                    extra={"worker_id": self.workerId, "job_id": str(jobId), "stage": "heartbeat", "error_type": type(error).__name__},
                )

    def _failClaimedJob(self, job, error, logFields, startedAt, originalError=None) -> None:
        logFields["stage"] = error.stage
        logFields["duration_ms"] = round((time.monotonic() - startedAt) * 1000)
        logFields["error_type"] = type(originalError or error).__name__
        try:
            terminal = self.queue.failJob(job.id, self.workerId, error)
        except Exception as stateError:
            logFields["error_type"] = type(stateError).__name__
            self.logger.error("could not update failed job state", extra=logFields)
            return
        logFields["max_attempts"] = self.settings.maxAttempts
        logFields["job_status"] = "failed" if terminal else "queued"
        self.logger.error(
            "scan job failed permanently" if terminal else "scan job queued for retry",
            extra=logFields,
        )
