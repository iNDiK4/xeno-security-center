import uuid
import enum
from datetime import datetime
from typing import Optional, List

from pydantic import BaseModel


class SeverityEnum(str, enum.Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class FindingResponse(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    asset_id: Optional[uuid.UUID] = None
    title: str
    description: str
    severity: SeverityEnum
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    epss_score: Optional[float] = None
    kev_active: bool
    cve_ids: Optional[list] = None
    cpe: Optional[str] = None
    scanner_engine: str
    scanner_confidence: float
    risk_score: Optional[float] = None
    risk_factors: Optional[dict] = None
    evidence: Optional[str] = None
    remediation: Optional[str] = None
    ai_explanation: Optional[str] = None
    ai_explanation_at: Optional[datetime] = None
    created_at: datetime
    fingerprint: Optional[str] = None
    status: str = "new"
    assignee: Optional[str] = None
    due_at: Optional[datetime] = None
    resolution_note: Optional[str] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    occurrence_count: int = 1
    updated_at: Optional[datetime] = None
    verification_status: str = "unverified"
    priority: str = "P4"
    canonical_key: Optional[str] = None
    source_count: int = 1
    accepted_until: Optional[datetime] = None
    accepted_reason: Optional[str] = None
    accepted_by: Optional[str] = None

    model_config = {"from_attributes": True}


class FindingListResponse(BaseModel):
    items: List[FindingResponse]
    total: int
    page: int
    page_size: int


class CVEEnrichmentRequest(BaseModel):
    finding_ids: List[uuid.UUID]


class AIExplanationResponse(BaseModel):
    finding_id: uuid.UUID
    explanation: str
    generated_at: datetime
