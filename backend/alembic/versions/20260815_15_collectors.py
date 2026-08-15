"""Add securely enrolled remote collectors."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision="20260815_15";down_revision="20260815_14";branch_labels=None;depends_on=None

def upgrade():
    op.create_table("collectors",
        sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),
        sa.Column("name",sa.String(150),nullable=False),
        sa.Column("site_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("sites.id",ondelete="SET NULL"),nullable=True),
        sa.Column("token_hash",sa.String(64),nullable=False),sa.Column("version",sa.String(50),server_default="unknown",nullable=False),
        sa.Column("capabilities",postgresql.JSON(),server_default="[]",nullable=False),sa.Column("is_active",sa.Boolean(),server_default=sa.true(),nullable=False),
        sa.Column("source_ip",sa.String(45),nullable=True),sa.Column("enrolled_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False),
        sa.Column("last_seen_at",sa.DateTime(),nullable=True),sa.Column("revoked_at",sa.DateTime(),nullable=True),
        sa.UniqueConstraint("name",name="uq_collectors_name"),sa.UniqueConstraint("token_hash",name="uq_collectors_token_hash"))
    for n in ("name","site_id","token_hash","last_seen_at"):op.create_index(f"ix_collectors_{n}","collectors",[n])
    op.create_table("collector_enrollments",
        sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("name",sa.String(150),nullable=False),
        sa.Column("site_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("sites.id",ondelete="SET NULL"),nullable=True),
        sa.Column("token_hash",sa.String(64),nullable=False),sa.Column("created_by",sa.String(150),nullable=False),
        sa.Column("created_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False),sa.Column("expires_at",sa.DateTime(),nullable=False),
        sa.Column("used_at",sa.DateTime(),nullable=True),sa.UniqueConstraint("token_hash",name="uq_collector_enrollments_token_hash"))
    op.create_index("ix_collector_enrollments_token_hash","collector_enrollments",["token_hash"]);op.create_index("ix_collector_enrollments_expires_at","collector_enrollments",["expires_at"])

def downgrade():op.drop_table("collector_enrollments");op.drop_table("collectors")
