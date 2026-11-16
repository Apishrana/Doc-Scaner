from uuid import UUID
from fastapi import APIRouter, Depends, Query, Response, status
from controllers.authController import getCurrentUser
from models.user import User
from sqlmodel import Session
from utils.db import getSession
from models.apiModels import (BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest)
from controllers.healthController import (
    healthController,
    databaseHealthController
)

healthRouter = APIRouter(tags=["health"])


@healthRouter.get("/health")
def health():
    return healthController()

@healthRouter.get("/health/db")
def databaseHealth(session: Session = Depends(getSession)):
    return databaseHealthController(session)
