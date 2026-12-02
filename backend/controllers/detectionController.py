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
)
from controllers.auditLogWriter import writeAuditLog
from models.apiModels import (
    BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest,
)

from pydantic import Field as SchemaField
from sqlmodel import Session, func, select
from utils.db import getSession, supabase
from utils.encryption import decryptFile

from controllers.privacyScannerController import (
    _ownedJob,
)


def _serializeDetection(detection: Detections, piiType: PiiTypes | None) -> dict:
    payload = detection.model_dump()
    if piiType is not None:
        payload["pii_type_code"] = piiType.code
        payload["pii_type_name"] = piiType.name
    return payload


def listDetectionsController(
    job_id: UUID,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    _ownedJob(job_id, user, session)
    rows = session.exec(
        select(Detections, PiiTypes)
        .join(PiiTypes, Detections.pii_type_id == PiiTypes.id, isouter=True)
        .where(Detections.scan_job_id == job_id)
        .offset(offset)
        .limit(limit)
    ).all()
    return [_serializeDetection(detection, piiType) for detection, piiType in rows]

def bulkUpdateDetectionsController(
    job_id: UUID,
    payload: BulkDetectionUpdate,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    job = _ownedJob(job_id, user, session)
    items = session.exec(
        select(Detections).where(
            Detections.scan_job_id == job_id, Detections.id.in_(payload.detection_ids)
        )
    ).all()
    if len(items) != len(set(payload.detection_ids)):
        raise HTTPException(404, "One or more detections not found")
    for item in items:
        item.action = payload.action
    session.add_all(items)
    writeAuditLog(user, "detections.reviewed", "document", job.document_id, session)
    session.commit()
    return {"updated_count": len(items)}

def getDetectionController(
    job_id: UUID,
    detection_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    _ownedJob(job_id, user, session)
    row = session.exec(
        select(Detections, PiiTypes)
        .join(PiiTypes, Detections.pii_type_id == PiiTypes.id, isouter=True)
        .where(Detections.id == detection_id, Detections.scan_job_id == job_id)
    ).first()
    if not row:
        raise HTTPException(404, "Detection not found")
    detection, piiType = row
    return _serializeDetection(detection, piiType)

def updateDetectionController(
    job_id: UUID,
    detection_id: UUID,
    payload: DetectionUpdate,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    _ownedJob(job_id, user, session)
    item = session.exec(
        select(Detections).where(
            Detections.id == detection_id, Detections.scan_job_id == job_id
        )
    ).first()
    if not item:
        raise HTTPException(404, "Detection not found")
    item.action = payload.action
    session.add(item)
    job = _ownedJob(job_id, user, session)
    writeAuditLog(user, "detection.reviewed", "document", job.document_id, session)
    session.commit()
    session.refresh(item)
    piiType = session.get(PiiTypes, item.pii_type_id)
    return _serializeDetection(item, piiType)
