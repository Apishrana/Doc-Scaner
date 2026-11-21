from sqlmodel import Session, select

from models.scans import PiiTypes, PolicyPiiTypes, ScanJobs, ScanPolicies

from app.worker.errors import PermanentWorkerError

DEFAULT_MIN_CONFIDENCE = 0.7


def resolvePolicy(
    session: Session, scanJob: ScanJobs
) -> tuple[list[PiiTypes], float]:
    if scanJob.policy_id is None:
        enabledTypes = session.exec(
            select(PiiTypes).where(PiiTypes.enabled.is_(True)).order_by(PiiTypes.id)
        ).all()
        return list(enabledTypes), DEFAULT_MIN_CONFIDENCE

    policy = session.get(ScanPolicies, scanJob.policy_id)
    if policy is None:
        raise PermanentWorkerError("Selected scan policy no longer exists", "policy.load")
    selectedTypeIds = session.exec(
        select(PolicyPiiTypes.pii_type_id).where(PolicyPiiTypes.id == policy.id)
    ).all()
    if not selectedTypeIds:
        return [], float(policy.min_confidence)
    selectedTypes = session.exec(
        select(PiiTypes)
        .where(PiiTypes.id.in_(selectedTypeIds), PiiTypes.enabled.is_(True))
        .order_by(PiiTypes.id)
    ).all()
    return list(selectedTypes), float(policy.min_confidence)
