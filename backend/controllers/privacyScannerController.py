from pathlib import PurePosixPath
import re
from uuid import UUID

from fastapi import HTTPException, Response
from models.scans import Documents, Redactions, ScanJobs, ScanPolicies
from models.user import User
from sqlmodel import Session, select
from utils.db import supabase
from utils.encryption import decryptFile


def _ownedJob(jobId: UUID, user: User, session: Session) -> ScanJobs:
    job = session.exec(
        select(ScanJobs)
        .join(Documents, ScanJobs.document_id == Documents.id)
        .where(ScanJobs.id == jobId, Documents.user_id == user.id)
    ).first()
    if not job:
        raise HTTPException(404, "Scan job not found")
    return job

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
    row = session.exec(
        select(Redactions, Documents)
        .join(ScanJobs, Redactions.scan_job_id == ScanJobs.id)
        .join(Documents, ScanJobs.document_id == Documents.id)
        .where(Redactions.id == redactionId, Documents.user_id == user.id)
    ).first()
    if not row:
        raise HTTPException(404, "Redaction not found")
    item, doc = row
    if not item.output_storage_key:
        raise HTTPException(404, "Sanitized file is not available")
    try:
        data = decryptFile(_storageContent(item.output_storage_key))
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(404, "Sanitized file is unavailable") from exc

    mimeType = doc.mime_type or "application/octet-stream"
    ext = {"application/pdf": ".pdf", "image/png": ".png", "image/jpeg": ".jpg"}.get(mimeType)
    if not ext:
        suffix = PurePosixPath(item.output_storage_key).name
        for candidate in (".pdf", ".png", ".jpg", ".jpeg"):
            if f"{candidate}.enc" in suffix or suffix.endswith(candidate):
                ext = candidate
                break
    safeBase = re.sub(r"[^A-Za-z0-9._-]", "_", doc.filename or f"sanitized-{redactionId}")
    if ext and not safeBase.lower().endswith(ext):
        safeBase = f"{safeBase}{ext}"
    filename = safeBase if safeBase.lower().startswith("sanitized") else f"sanitized-{safeBase}"
    return Response(
        data,
        media_type=mimeType,
        headers={
            "Content-Disposition": f'{disposition}; filename="{filename}"'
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
