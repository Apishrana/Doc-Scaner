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



def listPiiTypesController(
    enabled_only: bool = True,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    statement = select(PiiTypes)
    if enabled_only:
        statement = statement.where(PiiTypes.enabled.is_(True))
    return session.exec(statement.order_by(PiiTypes.id)).all()

def getPiiTypeController(
    pii_type_id: int,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    item = session.get(PiiTypes, pii_type_id)
    if not item or not item.enabled:
        raise HTTPException(404, "PII type not found")
    return item
