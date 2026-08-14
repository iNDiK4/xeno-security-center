"""Asset control, encrypted credentials, events and external scopes."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
revision="20260814_02";down_revision="20260814_01";branch_labels=None;depends_on=None
def upgrade():
    op.add_column("assets",sa.Column("device_type",sa.String(50),server_default="unknown",nullable=False))
    op.add_column("assets",sa.Column("approval_status",sa.String(30),server_default="unreviewed",nullable=False))
    op.add_column("assets",sa.Column("credential_status",sa.String(30),server_default="not_required",nullable=False))
    op.add_column("assets",sa.Column("is_new",sa.Boolean(),server_default=sa.true(),nullable=False))
    op.add_column("assets",sa.Column("last_inventory_at",sa.DateTime(),nullable=True))
    op.create_table("credentials",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("asset_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("assets.id",ondelete="CASCADE"),nullable=True),sa.Column("name",sa.String(255),nullable=False),sa.Column("kind",sa.String(30),nullable=False),sa.Column("username",sa.String(255),nullable=True),sa.Column("secret_ciphertext",sa.Text(),nullable=False),sa.Column("enabled",sa.Boolean(),server_default=sa.true(),nullable=False),sa.Column("last_test_at",sa.DateTime(),nullable=True),sa.Column("last_test_status",sa.String(50),nullable=True),sa.Column("created_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False))
    op.create_index("ix_credentials_asset_id","credentials",["asset_id"])
    op.create_table("security_events",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("event_type",sa.String(80),nullable=False),sa.Column("severity",sa.String(20),server_default="info",nullable=False),sa.Column("source_ip",sa.String(45),nullable=True),sa.Column("target",sa.String(255),nullable=True),sa.Column("title",sa.String(500),nullable=False),sa.Column("description",sa.Text(),server_default="",nullable=False),sa.Column("confidence",sa.Float(),server_default="0.8",nullable=False),sa.Column("acknowledged",sa.Boolean(),server_default=sa.false(),nullable=False),sa.Column("event_metadata",postgresql.JSON(),nullable=True),sa.Column("occurred_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False))
    op.create_index("ix_security_events_type","security_events",["event_type"]);op.create_index("ix_security_events_occurred","security_events",["occurred_at"])
    op.create_table("external_scopes",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("target",sa.String(255),unique=True,nullable=False),sa.Column("display_name",sa.String(255),nullable=False),sa.Column("ownership_confirmed",sa.Boolean(),server_default=sa.false(),nullable=False),sa.Column("confirmation_method",sa.String(50),nullable=True),sa.Column("confirmation_evidence",sa.Text(),nullable=True),sa.Column("allowed_checks",postgresql.JSON(),nullable=True),sa.Column("enabled",sa.Boolean(),server_default=sa.false(),nullable=False),sa.Column("created_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False))
    op.create_table("audit_logs",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("actor",sa.String(255),server_default="unknown",nullable=False),sa.Column("action",sa.String(20),nullable=False),sa.Column("resource",sa.String(500),nullable=False),sa.Column("source_ip",sa.String(45),nullable=True),sa.Column("status_code",sa.Integer(),nullable=False),sa.Column("details",postgresql.JSON(),nullable=True),sa.Column("occurred_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False))
def downgrade():
    op.drop_table("audit_logs");op.drop_table("external_scopes");op.drop_table("security_events");op.drop_table("credentials")
    for c in ["last_inventory_at","is_new","credential_status","approval_status","device_type"]:op.drop_column("assets",c)
