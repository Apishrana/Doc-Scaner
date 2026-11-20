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
from models.apiModels import (
    BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest,
)

from pydantic import Field as SchemaField
from sqlmodel import Session, func, select
from utils.db import getSession, supabase
from utils.encryption import decryptFile



def registerDeviceTokenController(
    payload: DeviceToken,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    user.fcm_token = payload.token
    session.add(user)
    session.commit()
    return Response(status_code=204)

def removeDeviceTokenController(
    user: User = Depends(getCurrentUser), session: Session = Depends(getSession)
):
    user.fcm_token = None
    session.add(user)
    session.commit()
    return Response(status_code=204)

def listNotificationsController(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return session.exec(
        select(Notifications)
        .where(Notifications.user_id == user.id)
        .order_by(Notifications.created_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()
