from uuid import UUID
from fastapi import APIRouter, Depends, Query, Response, status
from controllers.authController import getCurrentUser
from models.user import User
from sqlmodel import Session
from utils.db import getSession
from models.apiModels import (BulkDetectionUpdate, DeviceToken, DetectionUpdate, PolicyCreate, PolicyUpdate, RedactionRequest, ScanRequest)
from controllers.piiTypeController import (
    listPiiTypesController,
    getPiiTypeController
)

piiTypeRouter = APIRouter(tags=["piiType"])


@piiTypeRouter.get("/pii-types")
def listPiiTypes(
    enabled_only: bool = True,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return listPiiTypesController(enabled_only, user, session)

@piiTypeRouter.get("/pii-types/{pii_type_id}")
def getPiiType(
    pii_type_id: int,
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return getPiiTypeController(pii_type_id, user, session)
