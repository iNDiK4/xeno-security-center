import uuid
from datetime import datetime
from sqlalchemy import DateTime,ForeignKey,String,Text,UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped,mapped_column
from app.database import Base

class RemediationProject(Base):
    __tablename__="remediation_projects"
    id:Mapped[uuid.UUID]=mapped_column(UUID(as_uuid=True),primary_key=True,default=uuid.uuid4)
    name:Mapped[str]=mapped_column(String(200))
    description:Mapped[str]=mapped_column(Text,default="")
    owner:Mapped[str]=mapped_column(String(150),index=True)
    status:Mapped[str]=mapped_column(String(30),default="active",index=True)
    due_at:Mapped[datetime]=mapped_column(DateTime,index=True)
    created_by:Mapped[str]=mapped_column(String(150))
    created_at:Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
    updated_at:Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow,onupdate=datetime.utcnow)

class RemediationProjectFinding(Base):
    __tablename__="remediation_project_findings"
    __table_args__=(UniqueConstraint("project_id","finding_id",name="uq_project_finding"),)
    id:Mapped[uuid.UUID]=mapped_column(UUID(as_uuid=True),primary_key=True,default=uuid.uuid4)
    project_id:Mapped[uuid.UUID]=mapped_column(UUID(as_uuid=True),ForeignKey("remediation_projects.id",ondelete="CASCADE"),index=True)
    finding_id:Mapped[uuid.UUID]=mapped_column(UUID(as_uuid=True),ForeignKey("findings.id",ondelete="CASCADE"),index=True)
    added_at:Mapped[datetime]=mapped_column(DateTime,default=datetime.utcnow)
