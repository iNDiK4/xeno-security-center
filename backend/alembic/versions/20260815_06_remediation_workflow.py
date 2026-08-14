"""Add remediation comments and backfill severity-based SLA dates."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
revision = "20260815_06"
down_revision = "20260814_05"
branch_labels = None
depends_on = None

def upgrade():
    op.create_table("finding_comments",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("author", sa.String(255), nullable=False), sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(), server_default=sa.text("now()"), nullable=False))
    op.create_index("ix_finding_comments_finding_id", "finding_comments", ["finding_id"])
    op.create_index("ix_finding_comments_created_at", "finding_comments", ["created_at"])
    op.execute("""UPDATE findings SET due_at = created_at + CASE severity::text
        WHEN 'critical' THEN interval '1 day' WHEN 'high' THEN interval '7 days'
        WHEN 'medium' THEN interval '30 days' WHEN 'low' THEN interval '90 days'
        ELSE interval '180 days' END WHERE due_at IS NULL""")

def downgrade():
    op.drop_table("finding_comments")
