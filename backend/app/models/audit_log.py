import uuid
from datetime import datetime
from sqlalchemy import String,DateTime,Integer
from sqlalchemy.dialects.postgresql import UUID,JSON
from sqlalchemy.orm import Mapped,mapped_column
from app.database import Base
class AuditLog(Base):
    __tablename__="audit_logs"
    id:Mapped[uuid.UUID]=mapped_column(UUID(as_uuid=True),primary_key=True,default=uuid.uuid4)
    actor:Mapped[str]=mapped_column(String(255),default="unknown",index=True)
    action:Mapped[str]=mapped_column(String(20))
    resource:Mapped[str]=mapped_column(String(500))
    source_ip:Mapped[str|None]=mapped_column(String(45),nullable=True)
    status_code:Mapped[int]=mapped_column(Integer)
    details:Mapped[dict|None]=mapped_column(JSON,nullable=True)
    previous_hash:Mapped[str|None]=mapped_column(String(64),nullable=True)
    entry_hash:Mapped[str|None]=mapped_column(String(64),nullable=True,unique=True,index=True)
    occurred_at:Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow,index=True)
