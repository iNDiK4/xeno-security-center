"""Require pinned SSH host keys for managed access."""
from alembic import op
import sqlalchemy as sa
revision="20260814_03";down_revision="20260814_02";branch_labels=None;depends_on=None
def upgrade(): op.add_column("credentials",sa.Column("expected_host_key",sa.Text(),nullable=True))
def downgrade(): op.drop_column("credentials","expected_host_key")
