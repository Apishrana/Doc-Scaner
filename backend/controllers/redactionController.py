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
    _ownedRedaction,
    _redactedFile,
)
from controllers.auditLogWriter import writeAuditLog
from models.apiModels import (
    BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest,
)

from pydantic import Field as SchemaField
from sqlmodel import Session, func, select
from utils.db import getSession, supabase
from utils.encryption import decryptFile

def createRedactionController(
    job_id: UUID,
    payload: RedactionRequest,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    sourceJob = _ownedJob(job_id, user, session)
    if sourceJob.status != ScanJobStatus.Done:
        raise HTTPException(409, "Redaction requires a completed scan")

    redaction = Redactions(scan_job_id=sourceJob.id, mode=payload.mode)
    session.add(redaction)
    session.flush()
    redactionJob = ScanJobs(
        document_id=sourceJob.document_id,
        policy_id=sourceJob.policy_id,
        task_type="redaction",
        source_scan_job_id=sourceJob.id,
        redaction_id=redaction.id,
    )
    session.add(redactionJob)
    writeAuditLog(user, "redaction.queued", "document", sourceJob.document_id, session)
    session.commit()
    session.refresh(redaction)
    session.refresh(redactionJob)
    return {"redaction": redaction, "job": redactionJob}

def _serializeRedaction(
    redaction: Redactions,
    doc: Documents | None,
    redactionJob: ScanJobs | None,
) -> dict:
    payload = redaction.model_dump()
    if doc is not None:
        safeName = re.sub(r"[^A-Za-z0-9._-]", "_", doc.filename or "document")
        payload["output_file_name"] = f"sanitized-{safeName}"
        payload["mime_type"] = doc.mime_type
    if redactionJob is not None:
        payload["redacted_count"] = redactionJob.pii_count
    return payload


def listRedactionsController(
    job_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    job = _ownedJob(job_id, user, session)
    doc = session.get(Documents, job.document_id)
    redactions = session.exec(
        select(Redactions)
        .where(Redactions.scan_job_id == job_id)
        .order_by(Redactions.created_at.desc())
    ).all()
    if not redactions:
        return []
    redactionIds = [item.id for item in redactions]
    redactionJobs = {
        rj.redaction_id: rj
        for rj in session.exec(
            select(ScanJobs).where(ScanJobs.redaction_id.in_(redactionIds))
        ).all()
        if rj.redaction_id is not None
    }
    return [
        _serializeRedaction(item, doc, redactionJobs.get(item.id))
        for item in redactions
    ]

def getRedactionController(
    redaction_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    item = _ownedRedaction(redaction_id, user, session)
    sourceJob = session.get(ScanJobs, item.scan_job_id)
    doc = session.get(Documents, sourceJob.document_id) if sourceJob else None
    redactionJob = session.exec(
        select(ScanJobs).where(ScanJobs.redaction_id == item.id)
    ).first()
    return _serializeRedaction(item, doc, redactionJob)

def previewRedactionController(
    redaction_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return _redactedFile(redaction_id, user, session, "inline")

def downloadRedactionController(
    redaction_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return _redactedFile(redaction_id, user, session, "attachment")
