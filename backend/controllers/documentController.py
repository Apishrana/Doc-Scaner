import os
import re
from hashlib import sha256
from uuid import UUID, uuid4

from fastapi import HTTPException, UploadFile, status
from fastapi.responses import Response
from models.scans import Detections, Documents, Notifications, Redactions, ScanJobs
from models.user import User
from sqlmodel import Session, select
from utils.db import supabase
from utils.encryption import encryptFile
from utils.encryption import decryptFile
from controllers.auditLogWriter import writeAuditLog

_MAX_UPLOAD_BYTES = int(os.getenv("SCAN_WORKER_MAX_FILE_BYTES", str(25 * 1024 * 1024)))
_ALLOWED_MIME_TYPES = {"application/pdf", "image/png", "image/jpeg"}


def _detect_magic_mime(contents: bytes) -> str | None:
    if contents.startswith(b"%PDF-"):
        return "application/pdf"
    if contents.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if contents.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    return None


async def uploadController(file: UploadFile, user: User, session: Session):
    originalContent = await file.read()
    if not originalContent:
        raise HTTPException(status_code=422, detail="The selected file is empty")
    if len(originalContent) > _MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="The selected file exceeds the 25 MB limit",
        )
    actualMimeType = _detect_magic_mime(originalContent)
    if actualMimeType is None:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Only PDF, PNG, and JPEG files are supported",
        )
    declaredMimeType = (file.content_type or "").split(";", 1)[0].strip().lower()
    if declaredMimeType == "image/jpg":
        declaredMimeType = "image/jpeg"
    if declaredMimeType and declaredMimeType != "application/octet-stream":
        if declaredMimeType not in _ALLOWED_MIME_TYPES or declaredMimeType != actualMimeType:
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail="File content does not match its declared MIME type",
            )
    fileContent = encryptFile(originalContent)
    sha = sha256(fileContent).hexdigest()
    fileName = re.sub(r"[^a-zA-Z0-9._-]", "_", file.filename or "document") or "document"
    documentId = uuid4()
    storageKey = f"{user.id}/{documentId}/{fileName}/enc"
    try:
        supabase.storage.from_("scan files").upload(
            path=storageKey,
            file=fileContent,
            file_options={"content-type": "application/octet-stream"},
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail="Could not store the uploaded document") from exc
    doc = Documents(
        id=documentId,
        user_id=user.id,
        filename=fileName,
        mime_type=actualMimeType,
        size_bytes=len(fileContent),
        sha256=sha,
        storage_key=storageKey,
    )
    session.add(doc)
    writeAuditLog(user, "document.uploaded", "document", doc.id, session)
    session.commit()
    session.refresh(doc)
    return {"document": doc.model_dump(exclude={"user_id", "storage_key"})}


async def listDocumentsController(user: User, session: Session):
    return session.exec(
        select(Documents)
        .where(Documents.user_id == user.id)
        .order_by(Documents.updated_at.desc())
    ).all()


async def getDocumentsController(docId, user: User, session: Session):
    doc = _getOwnedDocument(docId, user, session)
    return doc


async def delDocumentsController(docId, user: User, session: Session):
    doc = _getOwnedDocument(docId, user, session)
    storageKeys: list[str] = [doc.storage_key] if doc.storage_key else []
    jobs = session.exec(select(ScanJobs).where(ScanJobs.document_id == doc.id)).all()
    jobIds = [job.id for job in jobs]
    if jobIds:
        redactions = session.exec(
            select(Redactions).where(Redactions.scan_job_id.in_(jobIds))
        ).all()
        for redaction in redactions:
            if redaction.output_storage_key:
                storageKeys.append(redaction.output_storage_key)

        for notification in session.exec(
            select(Notifications).where(Notifications.scan_job_id.in_(jobIds))
        ).all():
            session.delete(notification)

        for detection in session.exec(
            select(Detections).where(Detections.scan_job_id.in_(jobIds))
        ).all():
            session.delete(detection)

        # Delete redaction jobs before redactions/source scan jobs to satisfy FK constraints.
        for job in jobs:
            if job.task_type == "redaction" or job.redaction_id is not None or job.source_scan_job_id is not None:
                session.delete(job)
        session.flush()

        for redaction in redactions:
            session.delete(redaction)
        session.flush()

        for job in jobs:
            if job.task_type != "redaction" and job.redaction_id is None and job.source_scan_job_id is None:
                session.delete(job)
        session.flush()

    writeAuditLog(user, "document.deleted", "document", doc.id, session)
    session.delete(doc)
    session.commit()

    if storageKeys:
        try:
            supabase.storage.from_("scan files").remove(storageKeys)
        except Exception:  # noqa: BLE001
            pass
    return {"deleted": True}


async def downloadDocumentsController(docId, user: User, session: Session):
    doc = _getOwnedDocument(docId, user, session)
    if not doc.storage_key:
        raise HTTPException(status_code=404, detail="Original file not found")
    try:
        encrypted = supabase.storage.from_("scan files").download(doc.storage_key)
        contents = decryptFile(encrypted)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=404, detail="Original file not found") from exc
    safeName = re.sub(r"[^A-Za-z0-9._-]", "_", doc.filename or "document")
    return Response(
        content=contents,
        media_type=doc.mime_type or "application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{safeName}"'},
    )


def _getOwnedDocument(docId, user: User, session: Session):
    try:
        documentId = UUID(str(docId))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="Document not found") from exc
    doc = session.exec(
        select(Documents).where(
            Documents.user_id == user.id,
            Documents.id == documentId,
        )
    ).first()
    if doc is None:
        raise HTTPException(status_code=404, detail="Document not found")
    return doc
