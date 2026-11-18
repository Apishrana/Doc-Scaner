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



def writeAuditLog(
    user: User,
    action: str,
    entity: str,
    entityId: UUID | None,
    session: Session,
) -> AuditLogs:
    """Add an audit entry to the caller's transaction."""
    auditLog = AuditLogs(
        user_id=user.id,
        action=action,
        entity=entity,
        entity_id=entityId,
    )
    session.add(auditLog)
    return auditLog


def listAuditLogsController(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return session.exec(
        select(AuditLogs)
        .where(AuditLogs.user_id == user.id)
        .order_by(AuditLogs.created_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()
