from uuid import UUID
from fastapi import APIRouter, Depends, Query, Response, status
from controllers.authController import getCurrentUser
from models.user import User
from sqlmodel import Session
from utils.db import getSession
from models.apiModels import (BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest)
from controllers.policyController import (
    createPolicyController,
    listPoliciesController,
    getPolicyController,
    updatePolicyController,
    deletePolicyController
)

policyRouter = APIRouter(tags=["policy"])


@policyRouter.post("/policies", status_code=201)
def createPolicy(
    payload: PolicyCreate,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return createPolicyController(payload, user, session)

@policyRouter.get("/policies")
def listPolicies(
    user: User = Depends(getCurrentUser), session: Session = Depends(getSession)
):
    return listPoliciesController(user, session)

@policyRouter.get("/policies/{policy_id}")
def getPolicy(
    policy_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return getPolicyController(policy_id, user, session)

@policyRouter.patch("/policies/{policy_id}")
def updatePolicy(
    policy_id: UUID,
    payload: PolicyUpdate,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return updatePolicyController(policy_id, payload, user, session)

@policyRouter.delete("/policies/{policy_id}", status_code=204)
def deletePolicy(
    policy_id: UUID,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return deletePolicyController(policy_id, user, session)
