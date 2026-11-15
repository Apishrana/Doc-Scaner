from uuid import UUID
from fastapi import APIRouter, Depends, Query, Response, status
from controllers.authController import getCurrentUser
from models.user import User
from sqlmodel import Session
from utils.db import getSession
from models.apiModels import (BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest)
from controllers.notificationController import (
    registerDeviceTokenController,
    removeDeviceTokenController,
    listNotificationsController
)

notificationRouter = APIRouter(tags=["notification"])


@notificationRouter.put("/notifications/device-token", status_code=204)
def registerDeviceToken(
    payload: DeviceToken,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return registerDeviceTokenController(payload, user, session)

@notificationRouter.delete("/notifications/device-token", status_code=204)
def removeDeviceToken(
    user: User = Depends(getCurrentUser), session: Session = Depends(getSession)
):
    return removeDeviceTokenController(user, session)

@notificationRouter.get("/notifications")
def listNotifications(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return listNotificationsController(limit, offset, user, session)
