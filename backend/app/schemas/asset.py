import uuid
import enum
from datetime import datetime
from typing import Optional, List

from pydantic import BaseModel


class CriticalityEnum(str, enum.Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class AssetResponse(BaseModel):
    id: uuid.UUID
    hostname: str
    ip_address: str
    mac_address: Optional[str] = None
    os_guess: Optional[str] = None
    os_cpe: Optional[str] = None
    criticality: CriticalityEnum
    first_seen: datetime
    last_seen: datetime
    tags: Optional[dict] = None
    device_type: str = "unknown"
    approval_status: str = "unreviewed"
    credential_status: str = "not_required"
    is_new: bool = True
    last_inventory_at: Optional[datetime] = None
    display_name: Optional[str] = None
    owner: Optional[str] = None
    business_unit: Optional[str] = None
    environment: Optional[str] = None
    internet_exposed: bool = False
    identity_confidence: float = 0.5
    site_id: Optional[uuid.UUID] = None
    zone_id: Optional[uuid.UUID] = None
    lifecycle_status: str = "active"
    department: Optional[str] = None
    location: Optional[str] = None
    managed: Optional[bool] = None
    notes: Optional[str] = None
    last_successful_scan: Optional[datetime] = None
    last_observation_at: Optional[datetime] = None
    merged_into_id: Optional[uuid.UUID] = None
    archived_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class AssetListResponse(BaseModel):
    items: List[AssetResponse]
    total: int
    page: int
    page_size: int
