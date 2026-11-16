import re
from uuid import UUID

from controllers.authController import getCurrentUser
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
from pydantic import BaseModel
from pydantic import Field as SchemaField
from sqlmodel import Session, func, select
from utils.db import getSession, supabase
from utils.encryption import decryptFile

apiRouter = APIRouter(tags=["Privacy Scanner"])


class ScanRequest(BaseModel):
    policy_id: UUID | None = None


class DetectionUpdate(BaseModel):
    action: DetectionAction


class BulkDetectionUpdate(BaseModel):
    detection_ids: list[UUID] = SchemaField(min_length=1, max_length=500)
    action: DetectionAction


class PolicyCreate(BaseModel):
    name: str = SchemaField(min_length=1, max_length=120)
    min_confidence: float = SchemaField(default=0.7, ge=0, le=1)
    pii_type_ids: list[int] = SchemaField(default_factory=list)


class PolicyUpdate(BaseModel):
    name: str | None = SchemaField(default=None, min_length=1, max_length=120)
    min_confidence: float | None = SchemaField(default=None, ge=0, le=1)
    pii_type_ids: list[int] | None = None


class DeviceToken(BaseModel):
    token: str = SchemaField(min_length=1, max_length=4096)


class RedactionRequest(BaseModel):
    mode: RedactionMode = RedactionMode.Blackout


def _ownedJob(jobId: UUID, user: User, session: Session) -> ScanJobs:
    job = session.exec(
        select(ScanJobs)
        .join(Documents, ScanJobs.document_id == Documents.id)
        .where(ScanJobs.id == jobId, Documents.user_id == user.id)
    ).first()
    if not job:
        raise HTTPException(404, "Scan job not found")
    return job


def _writeAudit(
    user: User, action: str, entity: str, entityId: UUID | None, session: Session
):
    session.add(
        AuditLogs(user_id=user.id, action=action, entity=entity, entity_id=entityId)
    )


def _storageContent(key: str) -> bytes:
    try:
        return supabase.storage.from_("scan files").download(key)
    except Exception as exc:
        raise HTTPException(404, "File not found") from exc


@apiRouter.get("/documents/{document_id}/original/preview")
def previewOriginal(
    document_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    doc = session.exec(
        select(Documents).where(
            Documents.id == document_id, Documents.user_id == user.id
        )
    ).first()
    if not doc or not doc.storage_key:
        raise HTTPException(404, "Document not found")
    try:
        body = decryptFile(_storageContent(doc.storage_key))
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(404, "Original file not found") from exc
    name = re.sub(r"[^A-Za-z0-9._-]", "_", doc.filename or "document")
    return Response(
        body,
        media_type=doc.mime_type or "application/octet-stream",
        headers={"Content-Disposition": f'inline; filename="{name}"'},
    )


@apiRouter.post("/documents/{document_id}/scan", status_code=status.HTTP_202_ACCEPTED)
def createScan(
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


@apiRouter.get("/scan-jobs")
def listScans(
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


@apiRouter.get("/scan-jobs/{job_id}")
def getScan(
    job_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return _ownedJob(job_id, user, session)


@apiRouter.post("/scan-jobs/{job_id}/retry", status_code=status.HTTP_202_ACCEPTED)
def retryScan(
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


@apiRouter.post("/scan-jobs/{job_id}/cancel")
def cancelScan(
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


@apiRouter.get("/scan-jobs/{job_id}/detections")
def listDetections(
    job_id: UUID,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    _ownedJob(job_id, user, session)
    return session.exec(
        select(Detections)
        .where(Detections.scan_job_id == job_id)
        .offset(offset)
        .limit(limit)
    ).all()


@apiRouter.patch("/scan-jobs/{job_id}/detections/bulk")
def bulkUpdateDetections(
    job_id: UUID,
    payload: BulkDetectionUpdate,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    _ownedJob(job_id, user, session)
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
    session.commit()
    return {"updated_count": len(items)}


@apiRouter.get("/scan-jobs/{job_id}/detections/{detection_id}")
def getDetection(
    job_id: UUID,
    detection_id: UUID,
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
    return item


@apiRouter.patch("/scan-jobs/{job_id}/detections/{detection_id}")
def updateDetection(
    job_id: UUID,
    detection_id: UUID,
    payload: DetectionUpdate,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    item = getDetection(job_id, detection_id, user, session)
    item.action = payload.action
    session.add(item)
    session.commit()
    session.refresh(item)
    return item


@apiRouter.post("/scan-jobs/{job_id}/redactions", status_code=status.HTTP_202_ACCEPTED)
def createRedaction(
    job_id: UUID,
    payload: RedactionRequest,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    _ownedJob(job_id, user, session)
    # Rendering requires a worker processor, which is not present in this repository.
    raise HTTPException(501, "Redaction processing is not configured")


@apiRouter.get("/scan-jobs/{job_id}/redactions")
def listRedactions(
    job_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    _ownedJob(job_id, user, session)
    return session.exec(
        select(Redactions).where(Redactions.scan_job_id == job_id)
    ).all()


def _ownedRedaction(redactionId: UUID, user: User, session: Session) -> Redactions:
    item = session.exec(
        select(Redactions)
        .join(ScanJobs, Redactions.scan_job_id == ScanJobs.id)
        .join(Documents, ScanJobs.document_id == Documents.id)
        .where(Redactions.id == redactionId, Documents.user_id == user.id)
    ).first()
    if not item:
        raise HTTPException(404, "Redaction not found")
    return item


def _redactedFile(redactionId: UUID, user: User, session: Session, disposition: str):
    item = _ownedRedaction(redactionId, user, session)
    if not item.output_storage_key:
        raise HTTPException(404, "Sanitized file is not available")
    data = _storageContent(item.output_storage_key)
    return Response(
        data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'{disposition}; filename="sanitized-{redactionId}"'
        },
    )


@apiRouter.get("/redactions/{redaction_id}")
def getRedaction(
    redaction_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return _ownedRedaction(redaction_id, user, session)


@apiRouter.get("/redactions/{redaction_id}/preview")
def previewRedaction(
    redaction_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return _redactedFile(redaction_id, user, session, "inline")


@apiRouter.get("/redactions/{redaction_id}/download")
def downloadRedaction(
    redaction_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return _redactedFile(redaction_id, user, session, "attachment")


@apiRouter.post("/policies", status_code=201)
def createPolicy(
    payload: PolicyCreate,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    if payload.pii_type_ids:
        existing = session.exec(
            select(PiiTypes.id).where(PiiTypes.id.in_(payload.pii_type_ids))
        ).all()
        if set(existing) != set(payload.pii_type_ids):
            raise HTTPException(422, "Unknown PII type")
    policy = ScanPolicies(
        user_id=user.id,
        name=payload.name.strip(),
        min_confidence=payload.min_confidence,
    )
    session.add(policy)
    session.flush()
    session.add_all(
        [
            PolicyPiiTypes(id=policy.id, pii_type_id=typeId)
            for typeId in payload.pii_type_ids
        ]
    )
    session.commit()
    session.refresh(policy)
    return policy


@apiRouter.get("/policies")
def listPolicies(
    user: User = Depends(getCurrentUser), session: Session = Depends(getSession)
):
    return session.exec(
        select(ScanPolicies).where(ScanPolicies.user_id == user.id)
    ).all()


def _ownedPolicy(policyId: UUID, user: User, session: Session):
    policy = session.exec(
        select(ScanPolicies).where(
            ScanPolicies.id == policyId, ScanPolicies.user_id == user.id
        )
    ).first()
    if not policy:
        raise HTTPException(404, "Policy not found")
    return policy


@apiRouter.get("/policies/{policy_id}")
def getPolicy(
    policy_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    policy = _ownedPolicy(policy_id, user, session)
    typeIds = session.exec(
        select(PolicyPiiTypes.pii_type_id).where(PolicyPiiTypes.id == policy.id)
    ).all()
    return {**policy.model_dump(), "pii_type_ids": typeIds}


@apiRouter.patch("/policies/{policy_id}")
def updatePolicy(
    policy_id: UUID,
    payload: PolicyUpdate,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    policy = _ownedPolicy(policy_id, user, session)
    if payload.name is not None:
        policy.name = payload.name.strip()
    if payload.min_confidence is not None:
        policy.min_confidence = payload.min_confidence
    if payload.pii_type_ids is not None:
        if payload.pii_type_ids:
            existing = session.exec(
                select(PiiTypes.id).where(PiiTypes.id.in_(payload.pii_type_ids))
            ).all()
            if set(existing) != set(payload.pii_type_ids):
                raise HTTPException(422, "Unknown PII type")
        current = session.exec(
            select(PolicyPiiTypes).where(PolicyPiiTypes.id == policy.id)
        ).all()
        for link in current:
            session.delete(link)
        session.add_all(
            [
                PolicyPiiTypes(id=policy.id, pii_type_id=typeId)
                for typeId in payload.pii_type_ids
            ]
        )
    session.add(policy)
    session.commit()
    session.refresh(policy)
    return policy


@apiRouter.delete("/policies/{policy_id}", status_code=204)
def deletePolicy(
    policy_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    policy = _ownedPolicy(policy_id, user, session)
    if session.exec(
        select(ScanJobs.id).where(ScanJobs.policy_id == policy.id).limit(1)
    ).first():
        raise HTTPException(409, "Policy is used by a scan job")
    session.delete(policy)
    session.commit()
    return Response(status_code=204)


@apiRouter.get("/pii-types")
def listPiiTypes(
    enabled_only: bool = True,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    statement = select(PiiTypes)
    if enabled_only:
        statement = statement.where(PiiTypes.enabled.is_(True))
    return session.exec(statement.order_by(PiiTypes.id)).all()


@apiRouter.get("/pii-types/{pii_type_id}")
def getPiiType(
    pii_type_id: int,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    item = session.get(PiiTypes, pii_type_id)
    if not item or not item.enabled:
        raise HTTPException(404, "PII type not found")
    return item


@apiRouter.put("/notifications/device-token", status_code=204)
def registerDeviceToken(
    payload: DeviceToken,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    user.fcm_token = payload.token
    session.add(user)
    session.commit()
    return Response(status_code=204)


@apiRouter.delete("/notifications/device-token", status_code=204)
def removeDeviceToken(
    user: User = Depends(getCurrentUser), session: Session = Depends(getSession)
):
    user.fcm_token = None
    session.add(user)
    session.commit()
    return Response(status_code=204)


@apiRouter.get("/notifications")
def listNotifications(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return session.exec(
        select(Notifications)
        .where(Notifications.user_id == user.id)
        .order_by(Notifications.created_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()


@apiRouter.get("/dashboard/stats")
def dashboardStats(
    user: User = Depends(getCurrentUser), session: Session = Depends(getSession)
):
    docs = session.exec(
        select(func.count()).select_from(Documents).where(Documents.user_id == user.id)
    ).one()
    jobs = session.exec(
        select(func.count())
        .select_from(ScanJobs)
        .join(Documents, ScanJobs.document_id == Documents.id)
        .where(Documents.user_id == user.id)
    ).one()
    done = session.exec(
        select(func.count())
        .select_from(ScanJobs)
        .join(Documents, ScanJobs.document_id == Documents.id)
        .where(Documents.user_id == user.id, ScanJobs.status == ScanJobStatus.Done)
    ).one()
    detections = session.exec(
        select(func.coalesce(func.sum(ScanJobs.pii_count), 0))
        .join(Documents, ScanJobs.document_id == Documents.id)
        .where(Documents.user_id == user.id)
    ).one()
    return {
        "documents_count": docs,
        "scans_count": jobs,
        "completed_scans_count": done,
        "pii_detections_count": detections,
    }


@apiRouter.get("/dashboard/recent-scans")
def recentScans(
    limit: int = Query(default=10, ge=1, le=50),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return session.exec(
        select(ScanJobs)
        .join(Documents, ScanJobs.document_id == Documents.id)
        .where(Documents.user_id == user.id)
        .order_by(ScanJobs.created_at.desc())
        .limit(limit)
    ).all()


@apiRouter.get("/audit-logs")
def listAuditLogs(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return session.exec(
        select(AuditLogs)
        .where(AuditLogs.user_id == user.id)
        .order_by(AuditLogs.created_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()


@apiRouter.get("/health")
def health():
    return {"status": "ok"}


@apiRouter.get("/health/db")
def databaseHealth(session: Session = Depends(getSession)):
    try:
        session.exec(select(1)).one()
    except Exception as exc:
        raise HTTPException(503, "Database unavailable") from exc
    return {"status": "ok", "database": "ok"}
