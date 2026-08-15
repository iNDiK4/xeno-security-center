"""Reliable scan dispatch metadata and safe legacy pending cleanup."""
from alembic import op
import sqlalchemy as sa

revision = "20260815_18"
down_revision = "20260815_17"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("scan_jobs", sa.Column("dispatched_at", sa.DateTime(), nullable=True))
    op.add_column("scan_jobs", sa.Column("dispatch_attempts", sa.Integer(), server_default="0", nullable=False))
    op.add_column("scan_jobs", sa.Column("dispatch_error", sa.String(1000), nullable=True))
    op.create_index("ix_scan_jobs_dispatched_at", "scan_jobs", ["dispatched_at"])
    # Unknown legacy pending rows cannot safely be replayed: they may already have run.
    op.execute("""
        UPDATE scan_jobs
           SET status = 'failed', completed_at = now(),
               error_message = 'Задание потеряло связь с очередью до обновления диспетчера; запустите проверку повторно'
         WHERE status = 'pending' AND created_at < now() - interval '15 minutes'
    """)


def downgrade():
    op.drop_index("ix_scan_jobs_dispatched_at", table_name="scan_jobs")
    op.drop_column("scan_jobs", "dispatch_error")
    op.drop_column("scan_jobs", "dispatch_attempts")
    op.drop_column("scan_jobs", "dispatched_at")
