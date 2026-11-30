import re
from hashlib import sha256
from uuid import UUID, uuid4

from fastapi import HTTPException, UploadFile, status
from fastapi.responses import Response
from models.scans import Documents
from models.user import User
from sqlmodel import Session, select
from utils.db import supabase
from utils.encryption import encryptFile
from utils.encryption import decryptFile
from controllers.auditLogWriter import writeAuditLog


async def uploadController(file: UploadFile, user: User, session: Session):
    originalContent = await file.read()
    if not originalContent:
        raise HTTPException(status_code=422, detail="The selected file is empty")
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
        mime_type=file.content_type or "application/octet-stream",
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
    if doc.storage_key:
        supabase.storage.from_("scan files").remove([doc.storage_key])
    writeAuditLog(user, "document.deleted", "document", doc.id, session)
    session.delete(doc)
    session.commit()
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
