from uuid import UUID

from models.scans import DetectionAction, RedactionMode
from pydantic import BaseModel
from pydantic import Field as SchemaField


class ScanRequest(BaseModel):
    policy_id: UUID | None = None

class DetectionUpdate(BaseModel):
    action: DetectionAction

class BulkDetectionUpdate(BaseModel):
    detection_ids: list[UUID] = SchemaField(min_length=1, max_length=500)
    action: DetectionAction

class PolicyCreate(BaseModel):
    name: str = SchemaField(min_length=1, max_length=120)
    min_confidence: float = SchemaField(default=0.7, ge=0, le=1)
    pii_type_ids: list[int] = SchemaField(default_factory=list)

class PolicyUpdate(BaseModel):
    name: str | None = SchemaField(default=None, min_length=1, max_length=120)
    min_confidence: float | None = SchemaField(default=None, ge=0, le=1)
    pii_type_ids: list[int] | None = None

class DeviceToken(BaseModel):
    token: str = SchemaField(min_length=1, max_length=4096)

class RedactionRequest(BaseModel):
    mode: RedactionMode = RedactionMode.Blackout
