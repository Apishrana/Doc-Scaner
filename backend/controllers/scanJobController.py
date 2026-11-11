from controllers.authController import getCurrentUser
import re
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from models.scans import (
    AuditLogs,
    DetectionAction,
    Detections,
    Documents,
    Notifications,
    PiiTypes,
    PolicyPiiTypes,
    RedactionMode,
    Redactions,
    ScanJobs,
    ScanJobStatus,
    ScanPolicies,
)
from models.user import User
from controllers.privacyScannerController import (
    _ownedJob,
    _writeAudit,
)
from models.apiModels import (
    BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest,
)

from pydantic import Field as SchemaField
from sqlmodel import Session, func, select
from utils.db import getSession, supabase
from utils.encryption import decryptFile

from controllers.privacyScannerController import (
    _ownedJob,
    _writeAudit,
)


def createScanController(
    document_id: UUID,
    payload: ScanRequest = ScanRequest(),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    doc = session.exec(
        select(Documents).where(
            Documents.id == document_id, Documents.user_id == user.id
        )
    ).first()
    if not doc:
        raise HTTPException(404, "Document not found")
    if (
        payload.policy_id
        and not session.exec(
            select(ScanPolicies).where(
                ScanPolicies.id == payload.policy_id, ScanPolicies.user_id == user.id
            )
        ).first()
    ):
        raise HTTPException(404, "Policy not found")
    job = ScanJobs(
        document_id=doc.id,
        policy_id=payload.policy_id,
        status=ScanJobStatus.Queued,
        pii_count=0,
    )
    session.add(job)
    session.flush()
    _writeAudit(user, "scan.queued", "scan_job", job.id, session)
    session.commit()
    session.refresh(job)
    return job

def listScansController(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return session.exec(
        select(ScanJobs)
        .join(Documents, ScanJobs.document_id == Documents.id)
        .where(Documents.user_id == user.id)
        .order_by(ScanJobs.created_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()

def getScanController(
    job_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return _ownedJob(job_id, user, session)

def retryScanController(
    job_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    job = _ownedJob(job_id, user, session)
    if job.status != ScanJobStatus.Failed:
        raise HTTPException(409, "Only failed scans can be retried")
    job.status, job.error, job.started_at, job.finished_at = (
        ScanJobStatus.Queued,
        None,
        None,
        None,
    )
    _writeAudit(user, "scan.retried", "scan_job", job.id, session)
    session.add(job)
    session.commit()
    session.refresh(job)
    return job

def cancelScanController(
    job_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    job = _ownedJob(job_id, user, session)
    if job.status != ScanJobStatus.Queued:
        raise HTTPException(409, "Only queued scans can be cancelled")
    job.status = ScanJobStatus.Cancelled
    _writeAudit(user, "scan.cancelled", "scan_job", job.id, session)
    session.add(job)
    session.commit()
    session.refresh(job)
    return job
