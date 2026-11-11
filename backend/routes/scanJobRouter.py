from uuid import UUID
from fastapi import APIRouter, Depends, Query, Response, status
from controllers.authController import getCurrentUser
from models.user import User
from sqlmodel import Session
from utils.db import getSession
from models.apiModels import (BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest)
from controllers.scanJobController import (
    createScanController,
    listScansController,
    getScanController,
    retryScanController,
    cancelScanController
)

scanJobRouter = APIRouter(tags=["scanJob"])


@scanJobRouter.post("/documents/{document_id}/scan", status_code=status.HTTP_202_ACCEPTED)
def createScan(
    document_id: UUID,
    payload: ScanRequest = ScanRequest(),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return createScanController(document_id, payload, user, session)

@scanJobRouter.get("/scan-jobs")
def listScans(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return listScansController(limit, offset, user, session)

@scanJobRouter.get("/scan-jobs/{job_id}")
def getScan(
    job_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return getScanController(job_id, user, session)

@scanJobRouter.post("/scan-jobs/{job_id}/retry", status_code=status.HTTP_202_ACCEPTED)
def retryScan(
    job_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return retryScanController(job_id, user, session)

@scanJobRouter.post("/scan-jobs/{job_id}/cancel")
def cancelScan(
    job_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return cancelScanController(job_id, user, session)
