from uuid import UUID

from models.scans import AuditLogs
from models.user import User
from sqlmodel import Session


def writeAuditLog(
    user: User,
    action: str,
    entity: str,
    entityId: UUID | None,
    session: Session,
    ip: str | None = None,
) -> AuditLogs:
    """Add an audit entry to the caller's transaction."""
    auditLog = AuditLogs(
        user_id=user.id,
        action=action,
        entity=entity,
        entity_id=entityId,
        ip=ip,
    )
    session.add(auditLog)
    return auditLog
