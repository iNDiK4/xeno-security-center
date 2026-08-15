import uuid
import enum
from datetime import datetime
from typing import Optional, List

from pydantic import BaseModel, Field


class ScanTypeEnum(str, enum.Enum):
    discovery = "discovery"
    fingerprint = "fingerprint"
    full = "full"
    network_scan = "network_scan"
    web_scan = "web_scan"
    host_scan = "host_scan"


class ScanStatusEnum(str, enum.Enum):
    pending = "pending"
    running = "running"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


class ScanCreate(BaseModel):
    target: str = Field(..., description="Цель сканирования: IP, CIDR или домен")
    scan_type: ScanTypeEnum
    config: Optional[dict] = None
    policy_id: Optional[uuid.UUID] = None


class ScanResponse(BaseModel):
    id: uuid.UUID
    target: str
    scan_type: ScanTypeEnum
    status: ScanStatusEnum
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    created_at: datetime
    error_message: Optional[str] = None
    config: Optional[dict] = None
    findings_count: int
    progress: int = 0
    phase: Optional[str] = None
    degraded: bool = False
    policy_id: Optional[uuid.UUID] = None
    coverage_json: Optional[dict] = None
    dispatched_at: Optional[datetime] = None
    dispatch_attempts: int = 0
    dispatch_error: Optional[str] = None

    model_config = {"from_attributes": True}


class ScanListResponse(BaseModel):
    items: List[ScanResponse]
    total: int
    page: int
    page_size: int
