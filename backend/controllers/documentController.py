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
from models.apiModels import DocumentUploadComplete

_MAX_UPLOAD_BYTES = int(os.getenv("SCAN_WORKER_MAX_FILE_BYTES", str(25 * 1024 * 1024)))
_UPLOAD_CHUNK_BYTES = 1024 * 1024
_MAX_UPLOAD_PARTS = (_MAX_UPLOAD_BYTES + _UPLOAD_CHUNK_BYTES - 1) // _UPLOAD_CHUNK_BYTES
_ALLOWED_MIME_TYPES = {"application/pdf", "image/png", "image/jpeg"}


def _detect_magic_mime(contents: bytes) -> str | None:
    if contents.startswith(b"%PDF-"):
        return "application/pdf"
    if contents.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if contents.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    return None


def _uploadPartStorageKey(userId: UUID, uploadId: UUID, partIndex: int) -> str:
    return f"upload-parts/{userId}/{uploadId}/{partIndex:04d}.enc"


def _removeUploadParts(userId: UUID, uploadId: UUID, partCount: int) -> None:
    if partCount <= 0:
        return
    keys = [_uploadPartStorageKey(userId, uploadId, index) for index in range(partCount)]
    supabase.storage.from_("scan files").remove(keys)


def createDocumentUploadController() -> dict:
    return {
        "upload_id": str(uuid4()),
        "chunk_size": _UPLOAD_CHUNK_BYTES,
        "max_file_bytes": _MAX_UPLOAD_BYTES,
    }


def uploadDocumentPartController(uploadId: UUID, partIndex: int, contents: bytes, user: User):
    if partIndex < 0 or partIndex >= _MAX_UPLOAD_PARTS:
        raise HTTPException(status_code=422, detail="Invalid upload part number")
    if not contents or len(contents) > _UPLOAD_CHUNK_BYTES:
        raise HTTPException(status_code=413, detail="Upload parts must be between 1 byte and 1 MB")
    try:
        supabase.storage.from_("scan files").upload(
            path=_uploadPartStorageKey(user.id, uploadId, partIndex),
            file=encryptFile(contents),
            file_options={"content-type": "application/octet-stream", "upsert": "true"},
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail="Could not store an upload part") from exc
    return {"uploaded": True, "part_index": partIndex}


def completeDocumentUploadController(
    uploadId: UUID,
    payload: DocumentUploadComplete,
    user: User,
    session: Session,
):
    if payload.size_bytes > _MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="The selected file exceeds the configured upload limit")
    expectedParts = (payload.size_bytes + _UPLOAD_CHUNK_BYTES - 1) // _UPLOAD_CHUNK_BYTES
    if payload.part_count != expectedParts or expectedParts > _MAX_UPLOAD_PARTS:
        raise HTTPException(status_code=422, detail="Upload part count does not match the file size")

    originalContent = bytearray()
    bucket = supabase.storage.from_("scan files")
    try:
        for partIndex in range(expectedParts):
            encryptedPart = bucket.download(_uploadPartStorageKey(user.id, uploadId, partIndex))
            part = decryptFile(encryptedPart)
            expectedSize = min(_UPLOAD_CHUNK_BYTES, payload.size_bytes - partIndex * _UPLOAD_CHUNK_BYTES)
            if len(part) != expectedSize:
                raise ValueError("Upload part size mismatch")
            originalContent.extend(part)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail="Upload is incomplete or a part could not be verified") from exc

    actualMimeType = _detect_magic_mime(originalContent)
    if actualMimeType is None:
        raise HTTPException(status_code=415, detail="Only PDF, PNG, and JPEG files are supported")
    declaredMimeType = payload.mime_type.split(";", 1)[0].strip().lower()
    if declaredMimeType == "image/jpg":
        declaredMimeType = "image/jpeg"
    if declaredMimeType not in {"", "application/octet-stream", actualMimeType}:
        raise HTTPException(status_code=415, detail="File content does not match its declared MIME type")

    fileName = re.sub(r"[^a-zA-Z0-9._-]", "_", payload.filename) or "document"
    documentId = uuid4()
    encryptedContent = encryptFile(bytes(originalContent))
    storageKey = f"{user.id}/{documentId}/{fileName}/enc"
    try:
        bucket.upload(
            path=storageKey,
            file=encryptedContent,
            file_options={"content-type": "application/octet-stream"},
        )
        doc = Documents(
            id=documentId,
            user_id=user.id,
            filename=fileName,
            mime_type=actualMimeType,
            size_bytes=len(encryptedContent),
            sha256=sha256(encryptedContent).hexdigest(),
            storage_key=storageKey,
        )
        session.add(doc)
        writeAuditLog(user, "document.uploaded", "document", doc.id, session)
        session.commit()
        session.refresh(doc)
    except Exception as exc:  # noqa: BLE001
        session.rollback()
        try:
            bucket.remove([storageKey])
        except Exception:  # noqa: BLE001
            pass
        raise HTTPException(status_code=502, detail="Could not finish storing the uploaded document") from exc

    try:
        _removeUploadParts(user.id, uploadId, expectedParts)
    except Exception:  # noqa: BLE001
        pass
    return {"document": doc.model_dump(exclude={"user_id", "storage_key"})}


def cancelDocumentUploadController(uploadId: UUID, partCount: int, user: User):
    if partCount < 0 or partCount > _MAX_UPLOAD_PARTS:
        raise HTTPException(status_code=422, detail="Invalid upload part count")
    try:
        _removeUploadParts(user.id, uploadId, partCount)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail="Could not discard the incomplete upload") from exc
    return {"cancelled": True}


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
