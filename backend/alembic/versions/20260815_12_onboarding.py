"""Add persisted product settings for first-run onboarding."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
revision="20260815_12";down_revision="20260815_11";branch_labels=None;depends_on=None
def upgrade():
    op.create_table("system_settings",sa.Column("key",sa.String(100),primary_key=True),sa.Column("value_json",postgresql.JSON(),server_default="{}",nullable=False),sa.Column("updated_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False))
def downgrade(): op.drop_table("system_settings")
