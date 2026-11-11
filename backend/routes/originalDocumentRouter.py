from uuid import UUID
from fastapi import APIRouter, Depends, Query, Response, status
from controllers.authController import getCurrentUser
from models.user import User
from sqlmodel import Session
from utils.db import getSession
from uuid import UUID
from models.apiModels import (BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest)
from controllers.originalDocumentController import (
    previewOriginalController
)

originalDocumentRouter = APIRouter(tags=["document"])


@originalDocumentRouter.get("/documents/{document_id}/original/preview")
def previewOriginal(
    document_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return previewOriginalController(document_id, user, session)
