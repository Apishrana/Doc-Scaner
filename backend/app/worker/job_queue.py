from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import or_
from sqlmodel import Session, select

from models.scans import (
    Detections,
    DocumentStatus,
    Documents,
    Notifications,
    Redactions,
    ScanJobStatus,
    ScanJobs,
)
from utils.db import engine

from app.worker.config import WorkerSettings
from app.worker.errors import WorkerError


@dataclass
class JobResult:
    detections: list[Detections] = field(default_factory=list)
    redactionCount: int = 0
    sanitizedStorageKey: str | None = None


class JobQueue:
    """PostgreSQL queue implementation with transaction locks and lease recovery."""

    def __init__(self, settings: WorkerSettings, databaseEngine=engine):
        self.settings = settings
        self.databaseEngine = databaseEngine

    def claimNextJob(self, workerId: str) -> ScanJobs | None:
        with Session(self.databaseEngine) as session:
            statement = (
                select(ScanJobs)
                .where(
                    ScanJobs.status == ScanJobStatus.Queued,
                    ScanJobs.attempt_count < self.settings.maxAttempts,
                )
                .order_by(ScanJobs.created_at, ScanJobs.id)
                .limit(1)
                .with_for_update(skip_locked=True, of=ScanJobs)
            )
            job = session.exec(statement).first()
            if job is None:
                return None
            now = datetime.now(UTC)
            job.status = ScanJobStatus.Running
            job.started_at = now
            job.finished_at = None
            job.heartbeat_at = now
            job.worker_id = workerId
            job.attempt_count += 1
            job.error = None
            session.add(job)
            session.commit()
            session.refresh(job)
            return job

    def heartbeat(self, jobId: UUID, workerId: str) -> bool:
        now = datetime.now(UTC)
        with Session(self.databaseEngine) as session:
            job = session.exec(
                select(ScanJobs)
                .where(
                    ScanJobs.id == jobId,
                    ScanJobs.status == ScanJobStatus.Running,
                    ScanJobs.worker_id == workerId,
                )
                .with_for_update()
            ).first()
            if job is None:
                return False
            job.heartbeat_at = now
            session.add(job)
            session.commit()
            return True

    def recoverAbandonedJobs(self) -> tuple[int, int]:
        staleBefore = datetime.now(UTC) - timedelta(seconds=self.settings.staleJobAfter)
        recoveredCount = 0
        failedCount = 0
        with Session(self.databaseEngine) as session:
            statement = (
                select(ScanJobs)
                .where(
                    ScanJobs.status == ScanJobStatus.Running,
                    or_(
                        ScanJobs.heartbeat_at < staleBefore,
                        ScanJobs.heartbeat_at.is_(None) & (ScanJobs.started_at < staleBefore),
                    ),
                )
                .order_by(ScanJobs.started_at)
                .limit(self.settings.batchSize * 10)
                .with_for_update(skip_locked=True, of=ScanJobs)
            )
            staleJobs = session.exec(statement).all()
            now = datetime.now(UTC)
            for job in staleJobs:
                job.worker_id = None
                job.heartbeat_at = None
                job.started_at = None
                if job.attempt_count >= self.settings.maxAttempts:
                    job.status = ScanJobStatus.Failed
                    job.finished_at = now
                    job.error = "stage=lease; error=WorkerLeaseExpired"
                    failedCount += 1
                else:
                    job.status = ScanJobStatus.Queued
                    job.finished_at = None
                    job.error = "stage=lease; error=WorkerLeaseExpired; retrying"
                    recoveredCount += 1
                session.add(job)

            exhaustedJobs = session.exec(
                select(ScanJobs)
                .where(
                    ScanJobs.status == ScanJobStatus.Queued,
                    ScanJobs.attempt_count >= self.settings.maxAttempts,
                )
                .limit(self.settings.batchSize * 10)
                .with_for_update(skip_locked=True, of=ScanJobs)
            ).all()
            for job in exhaustedJobs:
                job.status = ScanJobStatus.Failed
                job.finished_at = now
                job.error = job.error or "stage=queue; error=MaxAttemptsReached"
                job.worker_id = None
                job.heartbeat_at = None
                session.add(job)
                failedCount += 1
            session.commit()
        return recoveredCount, failedCount

    def completeJob(self, jobId: UUID, workerId: str, result: JobResult) -> bool:
        with Session(self.databaseEngine) as session:
            job = session.exec(
                select(ScanJobs)
                .where(
                    ScanJobs.id == jobId,
                    ScanJobs.status == ScanJobStatus.Running,
                    ScanJobs.worker_id == workerId,
                )
                .with_for_update(skip_locked=True, of=ScanJobs)
            ).first()
            if job is None:
                return False
            document = session.get(Documents, job.document_id)
            if document is None:
                raise RuntimeError("Document disappeared while its job was running")

            if job.task_type == "redaction":
                if not job.redaction_id or not result.sanitizedStorageKey:
                    raise RuntimeError("Redaction result is missing its private output key")
                redaction = session.get(Redactions, job.redaction_id)
                if redaction is None:
                    raise RuntimeError("Redaction metadata disappeared while its job was running")
                redaction.output_storage_key = result.sanitizedStorageKey
                document.status = DocumentStatus.Redacted
                session.add(redaction)
                job.pii_count = result.redactionCount
            else:
                if result.detections:
                    session.add_all(result.detections)
                document.status = DocumentStatus.Scanned
                job.pii_count = len(result.detections)

            now = datetime.now(UTC)
            job.status = ScanJobStatus.Done
            job.finished_at = now
            job.heartbeat_at = None
            job.worker_id = None
            job.error = None
            if job.task_type == "redaction":
                notifTitle = "Sanitized document ready"
                notifBody = f"{document.filename}: {result.redactionCount} redaction(s) applied."
            else:
                notifTitle = "Scan completed"
                notifBody = f"{document.filename}: {len(result.detections)} PII item(s) detected."
            session.add(
                Notifications(
                    user_id=document.user_id,
                    title=notifTitle,
                    body=notifBody,
                    scan_job_id=job.id,
                )
            )
            session.add(document)
            session.add(job)
            session.commit()
            return True

    def failJob(self, jobId: UUID, workerId: str, error: WorkerError) -> bool:
        with Session(self.databaseEngine) as session:
            job = session.exec(
                select(ScanJobs)
                .where(
                    ScanJobs.id == jobId,
                    ScanJobs.status == ScanJobStatus.Running,
                    ScanJobs.worker_id == workerId,
                )
                .with_for_update(skip_locked=True, of=ScanJobs)
            ).first()
            if job is None:
                return False
            terminal = error.permanent or job.attempt_count >= self.settings.maxAttempts
            job.status = ScanJobStatus.Failed if terminal else ScanJobStatus.Queued
            job.finished_at = datetime.now(UTC) if terminal else None
            job.started_at = None
            job.heartbeat_at = None
            job.worker_id = None
            job.error = f"stage={error.stage}; error={type(error).__name__}"
            if terminal:
                document = session.get(Documents, job.document_id)
                if document is not None:
                    actionLabel = "Redaction" if job.task_type == "redaction" else "Scan"
                    session.add(
                        Notifications(
                            user_id=document.user_id,
                            title=f"{actionLabel} failed",
                            body=f"{document.filename}: {actionLabel.lower()} failed ({type(error).__name__}).",
                            scan_job_id=job.id,
                        )
                    )
            session.add(job)
            session.commit()
            return terminal
