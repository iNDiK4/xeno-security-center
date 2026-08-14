"""Add scoped API tokens, login throttling and tamper-evident audit fields."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
revision="20260815_08"; down_revision="20260815_07"; branch_labels=None; depends_on=None
def upgrade():
    op.create_table("api_tokens",
      sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("user_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("users.id",ondelete="CASCADE"),nullable=False),
      sa.Column("name",sa.String(100),nullable=False),sa.Column("prefix",sa.String(16),nullable=False),sa.Column("token_hash",sa.String(64),nullable=False),sa.Column("scopes",postgresql.JSON(),nullable=False),
      sa.Column("created_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False),sa.Column("expires_at",sa.DateTime(),nullable=True),sa.Column("last_used_at",sa.DateTime(),nullable=True),sa.Column("revoked_at",sa.DateTime(),nullable=True),sa.UniqueConstraint("token_hash"))
    for name in ("user_id","prefix","token_hash"): op.create_index(f"ix_api_tokens_{name}","api_tokens",[name])
    op.create_table("login_attempts",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("identity_hash",sa.String(64),nullable=False),sa.Column("source_ip",sa.String(45),nullable=False),sa.Column("successful",sa.Boolean(),server_default=sa.false(),nullable=False),sa.Column("occurred_at",sa.DateTime(),server_default=sa.text("now()"),nullable=False))
    for name in ("identity_hash","source_ip","occurred_at"): op.create_index(f"ix_login_attempts_{name}","login_attempts",[name])
    op.add_column("audit_logs",sa.Column("previous_hash",sa.String(64),nullable=True)); op.add_column("audit_logs",sa.Column("entry_hash",sa.String(64),nullable=True)); op.create_index("ix_audit_logs_entry_hash","audit_logs",["entry_hash"],unique=True)
def downgrade():
    op.drop_index("ix_audit_logs_entry_hash",table_name="audit_logs"); op.drop_column("audit_logs","entry_hash"); op.drop_column("audit_logs","previous_hash"); op.drop_table("login_attempts"); op.drop_table("api_tokens")
