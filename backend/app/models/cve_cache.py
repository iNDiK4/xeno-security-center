import uuid
from datetime import datetime

from sqlalchemy import String, DateTime, Float, Boolean, Text
from sqlalchemy.dialects.postgresql import UUID, JSON
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class CVEDetail(Base):
    __tablename__ = "cve_details"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    cve_id: Mapped[str] = mapped_column(String(20), unique=True)
    cvss_score: Mapped[float] = mapped_column(Float, default=0.0)
    cvss_vector: Mapped[str] = mapped_column(String(200), default="")
    cvss_version: Mapped[str | None] = mapped_column(String(10), nullable=True)
    epss_score: Mapped[float] = mapped_column(Float, default=0.0)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    kev_active: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_date_added: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    kev_due_date: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    kev_required_action: Mapped[str | None] = mapped_column(Text, nullable=True)
    known_ransomware_use: Mapped[str | None] = mapped_column(String(30), nullable=True)
    bdu_id: Mapped[str | None] = mapped_column(String(30), nullable=True, index=True)
    bdu_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    bdu_remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    bdu_source_url: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    bdu_fetched_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    source_metadata: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    description: Mapped[str] = mapped_column(Text, default="")
    published_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    references: Mapped[list | None] = mapped_column(JSON, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
