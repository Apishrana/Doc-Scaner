import re
from hashlib import sha256
from uuid import UUID

from fastapi import HTTPException, UploadFile, status
from fastapi.responses import Response
from controllers.auditController import writeAuditLog
from models.scans import Documents
from models.user import User
from sqlmodel import Session, select
from utils.db import supabase
from utils.encryption import encryptFile
from utils.encryption import decryptFile


async def uploadController(file: UploadFile, user: User, session: Session):
    fileContent = encryptFile(await file.read())
    sha = sha256(fileContent).hexdigest()
    fileName = re.sub(r"[^a-zA-Z0-9._-]", "_", file.filename)
    res = supabase.storage.from_("scan files").upload(
        path=f"{user.id}/{fileName}/enc",
        file=fileContent,
        file_options={
            "content-type": file.content_type,
        },
    )
    doc = Documents(
        user_id=user.id,
        filename=fileName,
        mime_type=file.content_type,
        size_bytes=len(fileContent),
        sha256=sha,
        storage_key=f"{user.id}/{fileName}/enc",
    )
    session.add(doc)
    writeAuditLog(user, "document.uploaded", "document", doc.id, session)
    session.commit()
    session.refresh(doc)
    return res


async def listDocumentsController(user: User, session: Session):
    return session.exec(select(Documents.id).where(Documents.user_id == user.id)).all()


async def getDocumentsController(docId, user: User, session: Session):
    doc = _getOwnedDocument(docId, user, session)
    return doc


async def delDocumentsController(docId, user: User, session: Session):
    doc = _getOwnedDocument(docId, user, session)
    if doc.storage_key:
        supabase.storage.from_("scan files").remove([doc.storage_key])
    session.delete(doc)
    writeAuditLog(user, "document.deleted", "document", doc.id, session)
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
    writeAuditLog(user, "document.original_downloaded", "document", doc.id, session)
    session.commit()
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
