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

def listRedactionsController(
    job_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    _ownedJob(job_id, user, session)
    return session.exec(
        select(Redactions).where(Redactions.scan_job_id == job_id)
    ).all()

def getRedactionController(
    redaction_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return _ownedRedaction(redaction_id, user, session)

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
