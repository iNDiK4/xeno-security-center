import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, Float, Boolean, Text
from sqlalchemy.dialects.postgresql import UUID, JSON
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base

class SecurityEvent(Base):
    __tablename__="security_events"
    id:Mapped[uuid.UUID]=mapped_column(UUID(as_uuid=True),primary_key=True,default=uuid.uuid4)
    event_type:Mapped[str]=mapped_column(String(80),index=True)
    severity:Mapped[str]=mapped_column(String(20),default="info",index=True)
    source_ip:Mapped[str|None]=mapped_column(String(45),nullable=True,index=True)
    target:Mapped[str|None]=mapped_column(String(255),nullable=True)
    title:Mapped[str]=mapped_column(String(500))
    description:Mapped[str]=mapped_column(Text,default="")
    confidence:Mapped[float]=mapped_column(Float,default=0.8)
    acknowledged:Mapped[bool]=mapped_column(Boolean,default=False)
    event_metadata:Mapped[dict|None]=mapped_column(JSON,nullable=True)
    occurred_at:Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow,index=True)

