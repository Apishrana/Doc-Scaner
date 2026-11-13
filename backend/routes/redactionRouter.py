from uuid import UUID
from fastapi import APIRouter, Depends, Query, Response, status
from controllers.authController import getCurrentUser
from models.user import User
from sqlmodel import Session
from utils.db import getSession
from models.apiModels import (BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest)
from controllers.redactionController import (
    createRedactionController,
    listRedactionsController,
    getRedactionController,
    previewRedactionController,
    downloadRedactionController
)

redactionRouter = APIRouter(tags=["redaction"])


@redactionRouter.post("/scan-jobs/{job_id}/redactions", status_code=status.HTTP_202_ACCEPTED)
def createRedaction(
    job_id: UUID,
    payload: RedactionRequest,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return createRedactionController(job_id, payload, user, session)

@redactionRouter.get("/scan-jobs/{job_id}/redactions")
def listRedactions(
    job_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return listRedactionsController(job_id, user, session)

@redactionRouter.get("/redactions/{redaction_id}")
def getRedaction(
    redaction_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return getRedactionController(redaction_id, user, session)

@redactionRouter.get("/redactions/{redaction_id}/preview")
def previewRedaction(
    redaction_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return previewRedactionController(redaction_id, user, session)

@redactionRouter.get("/redactions/{redaction_id}/download")
def downloadRedaction(
    redaction_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return downloadRedactionController(redaction_id, user, session)
