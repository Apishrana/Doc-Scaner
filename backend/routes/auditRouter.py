from controllers.auditController import listAuditLogsController
from controllers.authController import getCurrentUser
from fastapi import APIRouter, Depends, Query
from models.user import User
from sqlmodel import Session
from utils.db import getSession

auditRouter = APIRouter(tags=["audit"])


@auditRouter.get("/audit-logs")
def listAuditLogs(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    user: User = Depends(getCurrentUser),
    session: Session = Depends(getSession),
):
    return listAuditLogsController(limit, offset, user, session)
