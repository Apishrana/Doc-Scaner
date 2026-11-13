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
from models.apiModels import (
    BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest,
)

from pydantic import Field as SchemaField
from sqlmodel import Session, func, select
from utils.db import getSession, supabase
from utils.encryption import decryptFile

from controllers.privacyScannerController import (
    _ownedJob,
    _ownedRedaction,
    _redactedFile,
)


def createRedactionController(
    job_id: UUID,
    payload: RedactionRequest,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    _ownedJob(job_id, user, session)
    # Rendering requires a worker processor, which is not present in this repository.
    raise HTTPException(501, "Redaction processing is not configured")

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
