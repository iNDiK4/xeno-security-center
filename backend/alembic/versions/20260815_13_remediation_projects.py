"""Add remediation projects and finding membership."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
revision="20260815_13";down_revision="20260815_12";branch_labels=None;depends_on=None
def upgrade():
    op.create_table("remediation_projects",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("name",sa.String(200),nullable=False),sa.Column("description",sa.Text(),server_default="",nullable=False),sa.Column("owner",sa.String(150),nullable=False),sa.Column("status",sa.String(30),server_default="active",nullable=False),sa.Column("due_at",sa.DateTime(),nullable=False),sa.Column("created_by",sa.String(150),nullable=False),sa.Column("created_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False),sa.Column("updated_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False))
    for n in ("owner","status","due_at"):op.create_index(f"ix_remediation_projects_{n}","remediation_projects",[n])
    op.create_table("remediation_project_findings",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("project_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("remediation_projects.id",ondelete="CASCADE"),nullable=False),sa.Column("finding_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("findings.id",ondelete="CASCADE"),nullable=False),sa.Column("added_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False),sa.UniqueConstraint("project_id","finding_id",name="uq_project_finding"))
    op.create_index("ix_remediation_project_findings_project_id","remediation_project_findings",["project_id"]);op.create_index("ix_remediation_project_findings_finding_id","remediation_project_findings",["finding_id"])
def downgrade():op.drop_table("remediation_project_findings");op.drop_table("remediation_projects")
