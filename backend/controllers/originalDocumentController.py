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
    _storageContent,
)
from controllers.auditController import writeAuditLog
from models.apiModels import (
    BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest,
)

from pydantic import Field as SchemaField
from sqlmodel import Session, func, select
from utils.db import getSession, supabase
from utils.encryption import decryptFile

from controllers.privacyScannerController import (
    _storageContent,
)


def previewOriginalController(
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
    writeAuditLog(user, "document.original_previewed", "document", doc.id, session)
    session.commit()
    return Response(
        body,
        media_type=doc.mime_type or "application/octet-stream",
        headers={"Content-Disposition": f'inline; filename="{name}"'},
    )
