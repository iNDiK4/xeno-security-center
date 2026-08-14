import uuid
import enum
from datetime import datetime

from sqlalchemy import String, DateTime, Enum, UniqueConstraint, Boolean
from sqlalchemy.dialects.postgresql import UUID, JSON
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class CriticalityEnum(str, enum.Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("ip_address"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    hostname: Mapped[str] = mapped_column(String(255), default="")
    ip_address: Mapped[str] = mapped_column(String(45), unique=True)
    mac_address: Mapped[str | None] = mapped_column(String(17), nullable=True)
    os_guess: Mapped[str | None] = mapped_column(String(255), nullable=True)
    os_cpe: Mapped[str | None] = mapped_column(String(255), nullable=True)
    criticality: Mapped[CriticalityEnum] = mapped_column(
        Enum(CriticalityEnum, name="criticality_enum"), default=CriticalityEnum.medium
    )
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    tags: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    device_type: Mapped[str] = mapped_column(String(50), default="unknown")
    approval_status: Mapped[str] = mapped_column(String(30), default="unreviewed")
    credential_status: Mapped[str] = mapped_column(String(30), default="not_required")
    is_new: Mapped[bool] = mapped_column(Boolean, default=True)
    last_inventory_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
