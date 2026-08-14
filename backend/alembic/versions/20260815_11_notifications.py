"""Add notification channels, rules and delivery journal."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision="20260815_11"; down_revision="20260815_10"; branch_labels=None; depends_on=None

def upgrade():
    op.create_table("notification_channels",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("name",sa.String(150),nullable=False),sa.Column("channel_type",sa.String(30),nullable=False),sa.Column("enabled",sa.Boolean(),server_default=sa.true(),nullable=False),sa.Column("config_json",postgresql.JSON(),server_default="{}",nullable=False),sa.Column("secret_ciphertext",sa.Text()),sa.Column("created_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False),sa.Column("updated_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False))
    op.create_index("ix_notification_channels_channel_type","notification_channels",["channel_type"])
    op.create_table("notification_rules",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("channel_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("notification_channels.id",ondelete="CASCADE"),nullable=False),sa.Column("name",sa.String(150),nullable=False),sa.Column("enabled",sa.Boolean(),server_default=sa.true(),nullable=False),sa.Column("event_types",postgresql.JSON(),server_default="[]",nullable=False),sa.Column("minimum_severity",sa.String(20),server_default="high",nullable=False),sa.Column("filter_json",postgresql.JSON(),server_default="{}",nullable=False),sa.Column("cooldown_seconds",sa.Integer(),server_default="300",nullable=False),sa.Column("created_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False),sa.Column("updated_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False))
    op.create_index("ix_notification_rules_channel_id","notification_rules",["channel_id"])
    op.create_table("notification_deliveries",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("channel_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("notification_channels.id",ondelete="CASCADE"),nullable=False),sa.Column("rule_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("notification_rules.id",ondelete="SET NULL")),sa.Column("event_type",sa.String(80),nullable=False),sa.Column("severity",sa.String(20),nullable=False),sa.Column("dedup_key",sa.String(64),nullable=False),sa.Column("status",sa.String(20),server_default="pending",nullable=False),sa.Column("attempts",sa.Integer(),server_default="0",nullable=False),sa.Column("payload_json",postgresql.JSON(),server_default="{}",nullable=False),sa.Column("response_status",sa.Integer()),sa.Column("error",sa.Text()),sa.Column("next_attempt_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False),sa.Column("created_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False),sa.Column("sent_at",sa.DateTime()),sa.UniqueConstraint("rule_id","dedup_key",name="uq_notification_rule_dedup"))
    for n in ("channel_id","rule_id","event_type","severity","dedup_key","status","next_attempt_at"): op.create_index(f"ix_notification_deliveries_{n}","notification_deliveries",[n])

def downgrade():
    op.drop_table("notification_deliveries"); op.drop_table("notification_rules"); op.drop_table("notification_channels")
