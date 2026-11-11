from uuid import UUID
from fastapi import APIRouter, Depends, Query, Response, status
from controllers.authController import getCurrentUser
from models.user import User
from sqlmodel import Session
from utils.db import getSession
from models.apiModels import (BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest)
from controllers.detectionController import (
    listDetectionsController,
    bulkUpdateDetectionsController,
    getDetectionController,
    updateDetectionController
)

detectionRouter = APIRouter(tags=["detection"])


@detectionRouter.get("/scan-jobs/{job_id}/detections")
def listDetections(
    job_id: UUID,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return listDetectionsController(job_id, limit, offset, user, session)

@detectionRouter.patch("/scan-jobs/{job_id}/detections/bulk")
def bulkUpdateDetections(
    job_id: UUID,
    payload: BulkDetectionUpdate,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return bulkUpdateDetectionsController(job_id, payload, user, session)

@detectionRouter.get("/scan-jobs/{job_id}/detections/{detection_id}")
def getDetection(
    job_id: UUID,
    detection_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return getDetectionController(job_id, detection_id, user, session)

@detectionRouter.patch("/scan-jobs/{job_id}/detections/{detection_id}")
def updateDetection(
    job_id: UUID,
    detection_id: UUID,
    payload: DetectionUpdate,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return updateDetectionController(job_id, detection_id, payload, user, session)
