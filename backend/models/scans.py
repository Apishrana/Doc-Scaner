from datetime import UTC, datetime
from enum import Enum
from uuid import UUID, uuid4

from sqlalchemy import JSON, BigInteger, CheckConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlmodel import Field, SQLModel


class ScanStatus(str, Enum):
    Pending = "pending"
    Processing = "processing"
    Completed = "completed"
    Failed = "failed"


class ScanJobStatus(str, Enum):
    Queued = "queued"
    Running = "running"
    Done = "done"
    Failed = "failed"
    Cancelled = "cancelled"


class DocumentStatus(str, Enum):
    Uploaded = "uploaded"
    Scanned = "scanned"
    Redacted = "redacted"


class PiiValidator(str, Enum):
    Regex = "regex"
    Ocr = "ocr"
    Ner = "ner"


class PiiSeverity(str, Enum):
    Low = "low"
    Medium = "medium"
    High = "high"


class DetectionAction(str, Enum):
    Redact = "redact"
    Ignore = "ignore"
    Pending = "pending"


class RedactionMode(str, Enum):
    Blackout = "blackout"
    Mask = "mask"
    Remove = "remove"


class Scans(SQLModel, table=True):
    __tablename__ = "scans"
    id: UUID = Field(primary_key=True, default_factory=uuid4)
    user_id: UUID = Field(foreign_key="user.id")
    status: ScanStatus = ScanStatus.Pending
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ScanResults(SQLModel, table=True):
    __tablename__ = "scan_results"
    id: UUID = Field(primary_key=True, default_factory=uuid4)
    scan_id: UUID = Field(unique=True, foreign_key="scans.id")
    pii_count: int = Field(
        default=0, sa_column_args=[CheckConstraint("pii_count >= 0")]
    )
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class Documents(SQLModel, table=True):
    __tablename__ = "documents"
    id: UUID = Field(primary_key=True, default_factory=uuid4)
    user_id: UUID = Field(foreign_key="user.id")
    filename: str
    mime_type: str
    size_bytes: int = Field(
        sa_column_args=[CheckConstraint("size_bytes >= 0")], sa_type=BigInteger
    )
    sha256: str = Field(
        sa_column_args=[
            CheckConstraint("sha256 IS NULL OR length(sha256) = 64")
        ]
    )
    storage_key: str | None = None
    status: DocumentStatus = DocumentStatus.Uploaded
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        sa_column_kwargs={"onupdate": lambda: datetime.now(UTC)},
    )


class PiiTypes(SQLModel, table=True):
    __tablename__ = "pii_types"
    id: int | None = Field(primary_key=True, default=None)
    code: str = Field(unique=True)
    text: str
    name: str
    validator: PiiValidator = PiiValidator.Regex
    severity: PiiSeverity = PiiSeverity.Medium
    enabled: bool = True


class ScanPolicies(SQLModel, table=True):
    __tablename__ = "scan_policies"
    id: UUID = Field(primary_key=True, default_factory=uuid4)
    user_id: UUID = Field(foreign_key="user.id")
    name: str = Field(sa_column_args=[CheckConstraint("(length(name)>0)")])
    min_confidence: float = Field(
        default=0.7,
        sa_column_args=[CheckConstraint("min_confidence >=0 and min_confidence <=1 ")],
    )


class PolicyPiiTypes(SQLModel, table=True):
    __tablename__ = "policy_pii_types"
    id: UUID = Field(foreign_key="scan_policies.id", primary_key=True)
    pii_type_id: int = Field(foreign_key="pii_types.id", primary_key=True)


class ScanJobs(SQLModel, table=True):
    __tablename__ = "scan_jobs"
    id: UUID = Field(primary_key=True, default_factory=uuid4)
    document_id: UUID = Field(foreign_key="documents.id")
    policy_id: UUID | None = Field(default=None, foreign_key="scan_policies.id")
    status: ScanJobStatus = ScanJobStatus.Queued
    pii_count: int = Field(
        default=0, sa_column_args=[CheckConstraint("pii_count >= 0")]
    )
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    attempt_count: int = Field(default=0, sa_column_args=[CheckConstraint("attempt_count >= 0")])
    worker_id: str | None = None
    heartbeat_at: datetime | None = None
    task_type: str = "scan"
    source_scan_job_id: UUID | None = Field(default=None, foreign_key="scan_jobs.id")
    redaction_id: UUID | None = Field(default=None, foreign_key="redactions.id")


class Detections(SQLModel, table=True):
    __tablename__ = "detections"
    id: UUID = Field(primary_key=True, default_factory=uuid4)
    scan_job_id: UUID = Field(foreign_key="scan_jobs.id")
    pii_type_id: int = Field(foreign_key="pii_types.id")
    page_no: int | None = Field(
        default=None, sa_column_args=[CheckConstraint("page_no >= 1")]
    )
    bbox: dict[str, int] | None = Field(
        default=None, sa_type=JSON().with_variant(JSONB(), "postgresql")
    )
    masked_value: str | None = None
    value_hash: str | None = None
    confidence: float = Field(
        sa_column_args=[CheckConstraint("confidence >=0 and confidence <=1 ")],
    )
    source: PiiValidator = PiiValidator.Regex
    action: DetectionAction = DetectionAction.Pending


class Redactions(SQLModel, table=True):
    __tablename__ = "redactions"
    id: UUID = Field(primary_key=True, default_factory=uuid4)
    scan_job_id: UUID = Field(foreign_key="scan_jobs.id")
    mode: RedactionMode
    output_storage_key: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class AuditLogs(SQLModel, table=True):
    __tablename__ = "audit_logs"
    id: UUID = Field(primary_key=True, default_factory=uuid4)
    user_id: UUID = Field(foreign_key="user.id")
    action: str | None = None
    entity: str | None = None
    entity_id: UUID | None = None
    ip: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class Notifications(SQLModel, table=True):
    __tablename__ = "notifications"
    id: UUID = Field(primary_key=True, default_factory=uuid4)
    user_id: UUID = Field(foreign_key="user.id", index=True)
    title: str
    body: str
    scan_job_id: UUID | None = Field(default=None, foreign_key="scan_jobs.id")
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
