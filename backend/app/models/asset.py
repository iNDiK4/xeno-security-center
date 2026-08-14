import uuid
import enum
from datetime import datetime

from sqlalchemy import String, DateTime, Enum, UniqueConstraint, Boolean, Float, ForeignKey, Text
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
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    owner: Mapped[str | None] = mapped_column(String(255), nullable=True)
    business_unit: Mapped[str | None] = mapped_column(String(255), nullable=True)
    environment: Mapped[str | None] = mapped_column(String(30), nullable=True)
    internet_exposed: Mapped[bool] = mapped_column(Boolean, default=False)
    identity_confidence: Mapped[float] = mapped_column(Float, default=0.5)


class AssetIdentity(Base):
    __tablename__ = "asset_identities"
    __table_args__ = (UniqueConstraint("kind", "value", name="uq_asset_identity_kind_value"),)
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(30), index=True)
    value: Mapped[str] = mapped_column(String(500))
    source: Mapped[str] = mapped_column(String(50), default="unknown")
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class AssetObservation(Base):
    __tablename__ = "asset_observations"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(50), index=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    scan_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True)
    payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
