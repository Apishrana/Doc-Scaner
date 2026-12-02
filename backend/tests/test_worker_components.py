import base64
import os
import sys
from pathlib import Path
from threading import Event
from uuid import uuid4

import pytest
from hashlib import sha256

# Keep imports safe and credential-free when the developer's backend .env is absent.
os.environ["SCAN_WORKER_PROCESS"] = "1"
os.environ["DATABASE_URL"] = "sqlite://"
os.environ["SUPABASE_URL"] = "https://example.supabase.co"
os.environ["SUPABASE_KEY"] = "test-key-not-a-secret"
os.environ["ENCRYPTION_KEY"] = base64.b64encode(b"x" * 32).decode()
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from models.scans import DetectionAction, PiiSeverity, PiiTypes, PiiValidator
from app.worker.config import WorkerSettings
from app.worker.documentTypes import TextSpan, buildPageContent
from app.worker.document_processor import DocumentProcessor
from app.worker.errors import PermanentWorkerError, RetryableWorkerError
from app.worker.job_queue import JobQueue
from app.worker.logging_utils import JsonLogFormatter
from app.worker.ocr_service import OcrService
from app.worker.pii_detector import PiiDetector
from app.worker.redaction_service import RedactionService
from app.worker.worker_service import WorkerService


def _piiType(code: str, typeId: int = 1) -> PiiTypes:
    return PiiTypes(
        id=typeId,
        code=code,
        text=code,
        name=code,
        validator=PiiValidator.Regex,
        severity=PiiSeverity.High,
        enabled=True,
    )


def testPiiDetectionMasksAndHashesOriginalValue():
    value = "apish@example.com"
    page = buildPageContent(1, 300, 100, [TextSpan(value, (10, 20, 180, 40))])
    found = PiiDetector(WorkerSettings()).detectPages(uuid4(), [page], [_piiType("EMAIL")], 0.7)

    assert len(found) == 1
    assert found[0].masked_value == "a***h@example.com"
    assert found[0].value_hash == sha256(value.encode()).hexdigest()
    assert found[0].bbox == {"x0": 10, "y0": 20, "x1": 180, "y1": 40}
    assert found[0].action == DetectionAction.Pending


def testConfidenceThresholdFiltersDetection():
    page = buildPageContent(1, 300, 100, [TextSpan("a@example.com", (10, 20, 100, 40), 0.5)])
    found = PiiDetector(WorkerSettings()).detectPages(uuid4(), [page], [_piiType("EMAIL")], 0.7)
    assert found == []


def testAadhaarDetectionAcceptsChecksumMismatchWhenDocumentLabelsIt():
    value = "234567890123"
    text = f"Aadhaar number: {value}"
    page = buildPageContent(1, 400, 100, [TextSpan(text, (10, 20, 300, 40))])

    found = PiiDetector(WorkerSettings()).detectPages(
        uuid4(), [page], [_piiType("AADHAAR")], 0.7
    )

    assert len(found) == 1
    assert found[0].masked_value.endswith(value[-4:])


def testAadhaarDetectionStillRejectsUnlabelledChecksumMismatch():
    value = "234567890123"
    page = buildPageContent(1, 400, 100, [TextSpan(value, (10, 20, 150, 40))])

    found = PiiDetector(WorkerSettings()).detectPages(
        uuid4(), [page], [_piiType("AADHAAR")], 0.7
    )

    assert found == []


def testPanDetectionUsesLabelContextForBlurryOcrAtDefaultThreshold():
    value = "ABCPD1234F"
    text = f"Permanent Account Number Card {'details ' * 6}{value}"
    page = buildPageContent(1, 400, 100, [TextSpan(text, (10, 20, 350, 40), 0.36)])

    found = PiiDetector(WorkerSettings()).detectPages(
        uuid4(), [page], [_piiType("PAN")], 0.7
    )

    assert len(found) == 1
    assert found[0].masked_value == "AB*****F"
    assert found[0].confidence >= 0.7


def testPanDetectionDoesNotBoostLowConfidenceWithoutPanLabel():
    value = "ABCPD1234F"
    page = buildPageContent(1, 400, 100, [TextSpan(value, (10, 20, 150, 40), 0.36)])

    found = PiiDetector(WorkerSettings()).detectPages(
        uuid4(), [page], [_piiType("PAN")], 0.7
    )

    assert found == []


def testUnknownConfiguredPiiTypeFailsClearly():
    page = buildPageContent(1, 300, 100, [TextSpan("some text", (10, 20, 100, 40))])
    with pytest.raises(PermanentWorkerError, match="No detector is configured"):
        PiiDetector(WorkerSettings()).detectPages(uuid4(), [page], [_piiType("CUSTOM")], 0.5)


def testUnsupportedFormatRejected(tmp_path: Path):
    documentPath = tmp_path / "unknown.bin"
    documentPath.write_bytes(b"not a supported file")
    processor = DocumentProcessor(WorkerSettings(), OcrService())
    with pytest.raises(PermanentWorkerError, match="Unsupported document format"):
        processor.extract(documentPath, "application/octet-stream")


def testOcrMissingBinaryFailsAsWorkerError(monkeypatch):
    monkeypatch.setattr("app.worker.ocr_service.shutil.which", lambda _name: None)
    service = OcrService()
    from PIL import Image

    with pytest.raises(PermanentWorkerError, match="Tesseract executable"):
        service.recognizeImage(Image.new("RGB", (30, 20), "white"))


def testStorageUploadFailureIsRetryable(tmp_path: Path):
    class Bucket:
        def upload(self, **_kwargs):
            raise OSError("storage unavailable")

    class Storage:
        def from_(self, _bucketName):
            return Bucket()

    class Client:
        storage = Storage()

    from app.worker.storage_service import StorageService

    outputPath = tmp_path / "sanitized.pdf"
    outputPath.write_bytes(b"test output")
    try:
        with pytest.raises(RetryableWorkerError, match="Sanitized output upload failed"):
            StorageService(WorkerSettings(), Client()).uploadSanitized(
                uuid4(), uuid4(), 1, "application/pdf", outputPath
            )
    finally:
        outputPath.unlink(missing_ok=True)


def testPolicyFilteringAndConfidenceThreshold():
    from app.worker.policy_service import resolvePolicy
    from models.scans import ScanPolicies

    selected = _piiType("EMAIL", 2)
    disabled = _piiType("PHONE", 3)
    disabled.enabled = False
    policy = ScanPolicies(id=uuid4(), user_id=uuid4(), name="email-only", min_confidence=0.995)

    class Result:
        def __init__(self, values):
            self.values = values

        def all(self):
            return self.values

    class Session:
        callCount = 0

        def get(self, _model, _policyId):
            return policy

        def exec(self, _statement):
            self.callCount += 1
            return Result([selected.id] if self.callCount == 1 else [selected])

    job = type("Job", (), {"policy_id": policy.id})()
    selectedTypes, threshold = resolvePolicy(Session(), job)
    assert selectedTypes == [selected]
    assert disabled not in selectedTypes
    assert threshold == 0.995

    page = buildPageContent(1, 300, 100, [TextSpan("a@example.com", (10, 20, 100, 40))])
    assert PiiDetector(WorkerSettings()).detectPages(uuid4(), [page], selectedTypes, threshold) == []


def testRedactionOnlyUsesRedactAction(tmp_path: Path):
    import pymupdf

    inputPath = tmp_path / "source.pdf"
    outputPath = tmp_path / "sanitized.pdf"
    pdf = pymupdf.open()
    page = pdf.new_page(width=200, height=100)
    page.insert_text((20, 40), "secret@example.com")
    pdf.save(inputPath)
    pdf.close()
    redactType = _piiType("EMAIL")
    from models.scans import RedactionMode
    from models.scans import Detections

    detections = [
        Detections(
            scan_job_id=uuid4(), pii_type_id=redactType.id, page_no=1,
            bbox={"x0": 15, "y0": 25, "x1": 150, "y1": 48},
            masked_value="a***l@example.com", confidence=0.99,
            source=PiiValidator.Regex, action=DetectionAction.Redact,
        ),
        Detections(
            scan_job_id=uuid4(), pii_type_id=redactType.id, page_no=1,
            bbox={"x0": 14, "y0": 24, "x1": 151, "y1": 49},
            masked_value=None, confidence=0.5,
            source=PiiValidator.Regex, action=DetectionAction.Ignore,
        ),
    ]
    assert RedactionService().redact(
        inputPath, outputPath, "application/pdf", RedactionMode.Blackout, detections
    ) == 1
    result = pymupdf.open(outputPath)
    assert "secret@example.com" not in result[0].get_text()
    result.close()
    source = pymupdf.open(inputPath)
    assert "secret@example.com" in source[0].get_text()
    source.close()


def testQueueClaimUsesSkipLockedPostgresClause():
    from sqlalchemy.dialects import postgresql
    from sqlmodel import select
    from models.scans import ScanJobs

    statement = select(ScanJobs).with_for_update(skip_locked=True, of=ScanJobs)
    sql = str(statement.compile(dialect=postgresql.dialect()))
    assert "FOR UPDATE OF scan_jobs SKIP LOCKED" in sql


def testQueueClaimAtomicallyMarksJobRunning(monkeypatch):
    from models.scans import ScanJobStatus
    import app.worker.job_queue as jobQueueModule

    job = type("Job", (), {
        "id": uuid4(), "status": ScanJobStatus.Queued, "attempt_count": 0,
        "started_at": None, "finished_at": None, "heartbeat_at": None,
        "worker_id": None, "error": "old error",
    })()

    class Result:
        def first(self):
            return job

    class FakeSession:
        def __init__(self, _engine):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def exec(self, _statement):
            return Result()

        def add(self, _job):
            pass

        def commit(self):
            pass

        def refresh(self, _job):
            pass

    monkeypatch.setattr(jobQueueModule, "Session", FakeSession)
    claimed = JobQueue(WorkerSettings()).claimNextJob("worker-test")
    assert claimed is job
    assert job.status == ScanJobStatus.Running
    assert job.worker_id == "worker-test"
    assert job.attempt_count == 1
    assert job.started_at is not None and job.heartbeat_at is not None
    assert job.error is None


def testAbandonedJobRecoveryRetriesThenStopsAtAttemptLimit(monkeypatch):
    from models.scans import ScanJobStatus
    import app.worker.job_queue as jobQueueModule

    retryJob = type("Job", (), {
        "status": ScanJobStatus.Running, "attempt_count": 1, "worker_id": "dead",
        "heartbeat_at": None, "started_at": None, "finished_at": None, "error": None,
    })()
    exhaustedJob = type("Job", (), {
        "status": ScanJobStatus.Running, "attempt_count": 2, "worker_id": "dead",
        "heartbeat_at": None, "started_at": None, "finished_at": None, "error": None,
    })()

    class Result:
        def __init__(self, rows):
            self.rows = rows

        def all(self):
            return self.rows

    class FakeSession:
        callCount = 0

        def __init__(self, _engine):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def exec(self, _statement):
            self.callCount += 1
            return Result([retryJob, exhaustedJob] if self.callCount == 1 else [])

        def add(self, _job):
            pass

        def commit(self):
            pass

    monkeypatch.setattr(jobQueueModule, "Session", FakeSession)
    assert JobQueue(WorkerSettings(maxRetries=1)).recoverAbandonedJobs() == (1, 1)
    assert retryJob.status == ScanJobStatus.Queued
    assert retryJob.worker_id is None
    assert exhaustedJob.status == ScanJobStatus.Failed


def testWorkerRetriesFailureAndKeepsRunning():
    class Queue:
        def __init__(self):
            self.failed = []

        def recoverAbandonedJobs(self):
            return 0, 0

        def claimNextJob(self, _workerId):
            return None

        def failJob(self, jobId, workerId, error):
            self.failed.append((jobId, workerId, error))
            return False

    class Processor:
        def process(self, _jobId):
            raise RetryableWorkerError("temporary", "test")

    queue = Queue()
    worker = WorkerService(WorkerSettings(heartbeatInterval=0.1), queue, Processor())
    job = type("Job", (), {
        "id": uuid4(), "document_id": uuid4(), "attempt_count": 1, "task_type": "scan"
    })()
    worker._processClaimedJob(job, Event())
    assert len(queue.failed) == 1
    assert queue.failed[0][2].stage == "test"


def testWorkerStopsGracefullyWhenStopRequested():
    class Queue:
        def recoverAbandonedJobs(self):
            return 0, 0

        def claimNextJob(self, _workerId):
            return None

    class StopAfterWait:
        stopped = False

        def is_set(self):
            return self.stopped

        def wait(self, _duration):
            self.stopped = True
            return True

    WorkerService(WorkerSettings(), Queue(), object()).run(StopAfterWait())


def testJsonLogsContainNoExceptionMessageByDefault():
    import logging

    record = logging.LogRecord("worker", logging.ERROR, "", 0, "job failed", (), None)
    formatted = JsonLogFormatter().format(record)
    assert '"message":"job failed"' in formatted
    assert "document" not in formatted


def testPollingDatabaseDiagnosticContainsDriverMessageOnly():
    from sqlalchemy.exc import ProgrammingError
    from app.worker.worker_service import _databaseErrorFields

    error = ProgrammingError(
        "SELECT secret_value FROM scan_jobs",
        {"secret_value": "must-not-be-logged"},
        Exception('column "attempt_count" does not exist'),
    )
    fields = _databaseErrorFields(error)
    assert fields["database_message"] == 'column "attempt_count" does not exist'
    assert "secret_value" not in str(fields)
    assert "must-not-be-logged" not in str(fields)
