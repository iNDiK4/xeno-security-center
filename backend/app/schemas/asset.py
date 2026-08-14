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

    model_config = {"from_attributes": True}


class AssetListResponse(BaseModel):
    items: List[AssetResponse]
    total: int
    page: int
    page_size: int
