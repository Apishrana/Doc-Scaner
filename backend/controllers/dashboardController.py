from controllers.authController import getCurrentUser
import re
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from models.scans import (
    AuditLogs,
    DetectionAction,
    Detections,
    Documents,
    DocumentStatus,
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



def dashboardStatsController(
    user: User = Depends(getCurrentUser), session: Session = Depends(getSession)
):
    docs = session.exec(
        select(func.count()).select_from(Documents).where(Documents.user_id == user.id)
    ).one()
    jobs = session.exec(
        select(func.count())
        .select_from(ScanJobs)
        .join(Documents, ScanJobs.document_id == Documents.id)
        .where(Documents.user_id == user.id)
    ).one()
    done = session.exec(
        select(func.count())
        .select_from(ScanJobs)
        .join(Documents, ScanJobs.document_id == Documents.id)
        .where(Documents.user_id == user.id, ScanJobs.status == ScanJobStatus.Done)
    ).one()
    detections = session.exec(
        select(func.coalesce(func.sum(ScanJobs.pii_count), 0))
        .join(Documents, ScanJobs.document_id == Documents.id)
        .where(Documents.user_id == user.id)
    ).one()
    sanitized = session.exec(
        select(func.count())
        .select_from(Documents)
        .where(
            Documents.user_id == user.id,
            Documents.status == DocumentStatus.Redacted,
        )
    ).one()
    return {
        "documents_count": docs,
        "scans_count": jobs,
        "completed_scans_count": done,
        "pii_detections_count": detections,
        "protected_sanitized_count": sanitized,
    }

def recentScansController(
    limit: int = Query(default=10, ge=1, le=50),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return session.exec(
        select(ScanJobs)
        .join(Documents, ScanJobs.document_id == Documents.id)
        .where(Documents.user_id == user.id)
        .order_by(ScanJobs.created_at.desc())
        .limit(limit)
    ).all()
