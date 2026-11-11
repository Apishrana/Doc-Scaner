from uuid import UUID

from fastapi import HTTPException, Response
from models.scans import AuditLogs, Documents, Redactions, ScanJobs, ScanPolicies
from models.user import User
from sqlmodel import Session, select
from utils.db import supabase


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

def _ownedPolicy(policyId: UUID, user: User, session: Session):
    policy = session.exec(
        select(ScanPolicies).where(
            ScanPolicies.id == policyId, ScanPolicies.user_id == user.id
        )
    ).first()
    if not policy:
        raise HTTPException(404, "Policy not found")
    return policy
