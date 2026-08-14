import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, Boolean, Text
from sqlalchemy.dialects.postgresql import UUID, JSON
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base

class ExternalScope(Base):
    __tablename__="external_scopes"
    id:Mapped[uuid.UUID]=mapped_column(UUID(as_uuid=True),primary_key=True,default=uuid.uuid4)
    target:Mapped[str]=mapped_column(String(255),unique=True)
    display_name:Mapped[str]=mapped_column(String(255))
    ownership_confirmed:Mapped[bool]=mapped_column(Boolean,default=False)
    confirmation_method:Mapped[str|None]=mapped_column(String(50),nullable=True)
    confirmation_evidence:Mapped[str|None]=mapped_column(Text,nullable=True)
    allowed_checks:Mapped[dict|None]=mapped_column(JSON,nullable=True)
    enabled:Mapped[bool]=mapped_column(Boolean,default=False)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)

