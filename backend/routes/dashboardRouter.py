from uuid import UUID
from fastapi import APIRouter, Depends, Query, Response, status
from controllers.authController import getCurrentUser
from models.user import User
from sqlmodel import Session
from utils.db import getSession
from models.apiModels import (BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest)
from controllers.dashboardController import (
    dashboardStatsController,
    recentScansController
)

dashboardRouter = APIRouter(tags=["dashboard"])


@dashboardRouter.get("/dashboard/stats")
def dashboardStats(
    user: User = Depends(getCurrentUser), session: Session = Depends(getSession)
):
    return dashboardStatsController(user, session)

@dashboardRouter.get("/dashboard/recent-scans")
def recentScans(
    limit: int = Query(default=10, ge=1, le=50),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return recentScansController(limit, user, session)
