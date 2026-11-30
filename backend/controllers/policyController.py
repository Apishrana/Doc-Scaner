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
from controllers.privacyScannerController import (
    _ownedPolicy,
)
from controllers.auditLogWriter import writeAuditLog
from models.apiModels import (
    BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest,
)

from pydantic import Field as SchemaField
from sqlmodel import Session, func, select
from utils.db import getSession, supabase
from utils.encryption import decryptFile

from controllers.privacyScannerController import (
    _ownedPolicy,
)


def createPolicyController(
    payload: PolicyCreate,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    policyName = payload.name.strip()
    if not policyName:
        raise HTTPException(422, "Policy name cannot be empty")
    piiTypeIds = list(dict.fromkeys(payload.pii_type_ids))
    if piiTypeIds:
        existing = session.exec(
            select(PiiTypes.id).where(PiiTypes.id.in_(piiTypeIds))
        ).all()
        if set(existing) != set(piiTypeIds):
            raise HTTPException(422, "Unknown PII type")
    policy = ScanPolicies(
        user_id=user.id,
        name=policyName,
        min_confidence=payload.min_confidence,
    )
    session.add(policy)
    session.flush()
    session.add_all(
        [
            PolicyPiiTypes(id=policy.id, pii_type_id=typeId)
            for typeId in piiTypeIds
        ]
    )
    writeAuditLog(user, "policy.created", "policy", policy.id, session)
    session.commit()
    session.refresh(policy)
    return {**policy.model_dump(), "pii_type_ids": piiTypeIds}

def listPoliciesController(
    user: User = Depends(getCurrentUser), session: Session = Depends(getSession)
):
    return session.exec(
        select(ScanPolicies).where(ScanPolicies.user_id == user.id)
    ).all()

def getPolicyController(
    policy_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    policy = _ownedPolicy(policy_id, user, session)
    typeIds = session.exec(
        select(PolicyPiiTypes.pii_type_id).where(PolicyPiiTypes.id == policy.id)
    ).all()
    return {**policy.model_dump(), "pii_type_ids": typeIds}

def updatePolicyController(
    policy_id: UUID,
    payload: PolicyUpdate,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    policy = _ownedPolicy(policy_id, user, session)
    if payload.name is not None:
        policy.name = payload.name.strip()
    if payload.min_confidence is not None:
        policy.min_confidence = payload.min_confidence
    if payload.pii_type_ids is not None:
        if payload.pii_type_ids:
            existing = session.exec(
                select(PiiTypes.id).where(PiiTypes.id.in_(payload.pii_type_ids))
            ).all()
            if set(existing) != set(payload.pii_type_ids):
                raise HTTPException(422, "Unknown PII type")
        current = session.exec(
            select(PolicyPiiTypes).where(PolicyPiiTypes.id == policy.id)
        ).all()
        for link in current:
            session.delete(link)
        session.add_all(
            [
                PolicyPiiTypes(id=policy.id, pii_type_id=typeId)
                for typeId in payload.pii_type_ids
            ]
        )
    session.add(policy)
    writeAuditLog(user, "policy.updated", "policy", policy.id, session)
    session.commit()
    session.refresh(policy)
    return policy

def deletePolicyController(
    policy_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    policy = _ownedPolicy(policy_id, user, session)
    if session.exec(
        select(ScanJobs.id).where(ScanJobs.policy_id == policy.id).limit(1)
    ).first():
        raise HTTPException(409, "Policy is used by a scan job")
    session.delete(policy)
    writeAuditLog(user, "policy.deleted", "policy", policy.id, session)
    session.commit()
    return Response(status_code=204)
