import uuid
from datetime import datetime
from sqlalchemy import String, DateTime, Boolean, ForeignKey, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base

class Credential(Base):
    __tablename__="credentials"
    id:Mapped[uuid.UUID]=mapped_column(UUID(as_uuid=True),primary_key=True,default=uuid.uuid4)
    asset_id:Mapped[uuid.UUID|None]=mapped_column(UUID(as_uuid=True),ForeignKey("assets.id",ondelete="CASCADE"),nullable=True,index=True)
    name:Mapped[str]=mapped_column(String(255))
    kind:Mapped[str]=mapped_column(String(30))
    username:Mapped[str|None]=mapped_column(String(255),nullable=True)
    secret_ciphertext:Mapped[str]=mapped_column(Text)
    expected_host_key:Mapped[str|None]=mapped_column(Text,nullable=True)
    enabled:Mapped[bool]=mapped_column(Boolean,default=True)
    last_test_at:Mapped[datetime|None]=mapped_column(DateTime,nullable=True)
    last_test_status:Mapped[str|None]=mapped_column(String(50),nullable=True)
    created_at:Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
