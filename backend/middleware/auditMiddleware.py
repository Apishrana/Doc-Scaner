import logging
from uuid import UUID

from fastapi import Request
from jose import JWTError, jwt
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from controllers.authController import ALGORITHM, SECRET_KEY
from models.scans import AuditLogs
from models.user import User
from sqlmodel import Session
import utils.db as db_utils

logger = logging.getLogger(__name__)


class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, callNext) -> Response:
        response = await callNext(request)
        userId = self._getUserId(request)
        if userId is not None:
            self._recordRequest(request, response.status_code, userId)
        return response

    @staticmethod
    def _getUserId(request: Request) -> UUID | None:
        authorization = request.headers.get("authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return None
        try:
            userId = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM]).get("sub")
            return UUID(userId) if userId else None
        except (JWTError, TypeError, ValueError):
            return None

    @staticmethod
    def _recordRequest(request: Request, statusCode: int, userId: UUID) -> None:
        route = request.scope.get("route")
        routePath = getattr(route, "path", request.url.path)
        entityId = None
        for value in request.scope.get("path_params", {}).values():
            try:
                entityId = UUID(str(value))
                break
            except (TypeError, ValueError):
                continue

        clientIp = request.client.host if request.client else None
        action = f"{request.method} {routePath} -> {statusCode}"
        try:
            with Session(db_utils.engine) as session:
                if session.get(User, userId) is None:
                    return
                session.add(
                    AuditLogs(
                        user_id=userId,
                        action=action,
                        entity=routePath,
                        entity_id=entityId,
                        ip=clientIp,
                    )
                )
                session.commit()
        except Exception:
            logger.exception("Could not save API audit event")
