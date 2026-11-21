import tempfile
from pathlib import Path
from uuid import UUID

from sqlmodel import Session, select

from models.scans import (
    DetectionAction,
    Detections,
    Documents,
    Redactions,
    ScanJobStatus,
    ScanJobs,
)
from utils.db import engine

from app.worker.config import WorkerSettings
from app.worker.document_processor import DocumentProcessor
from app.worker.errors import PermanentWorkerError
from app.worker.job_queue import JobResult
from app.worker.ocr_service import OcrService
from app.worker.pii_detector import PiiDetector
from app.worker.policy_service import resolvePolicy
from app.worker.redaction_service import RedactionService
from app.worker.storage_service import StorageService


class JobProcessor:
    """Runs a scan or redaction task without depending on FastAPI."""

    def __init__(
        self,
        settings: WorkerSettings,
        databaseEngine=engine,
        storageService: StorageService | None = None,
    ):
        self.settings = settings
        self.databaseEngine = databaseEngine
        self.storageService = storageService or StorageService(settings)
        self.ocrService = OcrService(settings.ocrLanguage)
        self.documentProcessor = DocumentProcessor(settings, self.ocrService)
        self.piiDetector = PiiDetector(settings)
        self.redactionService = RedactionService()

    def process(self, jobId: UUID) -> JobResult:
        with Session(self.databaseEngine) as session:
            job = session.get(ScanJobs, jobId)
            if job is None or job.status.value != "running":
                raise PermanentWorkerError("Claimed job is no longer running", "queue.verify")
            document = session.get(Documents, job.document_id)
            if document is None:
                raise PermanentWorkerError("Job document does not exist", "document.load")
            documentId = document.id
            mimeType = document.mime_type

            if job.task_type == "redaction":
                if not job.source_scan_job_id or not job.redaction_id:
                    raise PermanentWorkerError("Redaction task references are missing", "redact.load")
                sourceJob = session.get(ScanJobs, job.source_scan_job_id)
                redaction = session.get(Redactions, job.redaction_id)
                if sourceJob is None or sourceJob.status.value != "done" or redaction is None:
                    raise PermanentWorkerError("Source scan or redaction record is unavailable", "redact.load")
                sourceDetections = session.exec(
                    select(Detections).where(
                        Detections.scan_job_id == sourceJob.id,
                        Detections.action == DetectionAction.Redact,
                    )
                ).all()
                redactionMode = redaction.mode
            elif job.task_type == "scan":
                selectedTypes, minConfidence = resolvePolicy(session, job)
            else:
                raise PermanentWorkerError("Unknown scan task type", "queue.dispatch")

        self.settings.tempDirectory.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix=f"job-{jobId}-", dir=self.settings.tempDirectory
        ) as tempName:
            tempDirectory = Path(tempName)
            originalPath = self.storageService.downloadOriginal(document, tempDirectory)
            actualMimeType, pages = self.documentProcessor.extract(originalPath, mimeType)

            if job.task_type == "scan":
                newDetections = self.piiDetector.detectPages(
                    jobId, pages, selectedTypes, minConfidence
                )
                return JobResult(detections=newDetections)

            outputExtension = {
                "application/pdf": ".pdf",
                "image/png": ".png",
                "image/jpeg": ".jpg",
            }[actualMimeType]
            outputPath = tempDirectory / f"sanitized{outputExtension}"
            redactionCount = self.redactionService.redact(
                originalPath,
                outputPath,
                actualMimeType,
                redactionMode,
                list(sourceDetections),
            )
            sanitizedKey = self.storageService.uploadSanitized(
                document.user_id,
                job.redaction_id,
                job.attempt_count,
                actualMimeType,
                outputPath,
            )
            return JobResult(
                redactionCount=redactionCount,
                sanitizedStorageKey=sanitizedKey,
            )
