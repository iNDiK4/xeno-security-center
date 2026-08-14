import uuid
import enum
from datetime import datetime

from sqlalchemy import String, DateTime, Enum, Integer
from sqlalchemy.dialects.postgresql import UUID, JSON
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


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


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    target: Mapped[str] = mapped_column(String(255))
    scan_type: Mapped[ScanTypeEnum] = mapped_column(Enum(ScanTypeEnum, name="scan_type_enum"))
    status: Mapped[ScanStatusEnum] = mapped_column(
        Enum(ScanStatusEnum, name="scan_status_enum"), default=ScanStatusEnum.pending
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    error_message: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    config: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
