"""Normalized TLS certificate inventory and history."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
revision="20260815_17";down_revision="20260815_16";branch_labels=None;depends_on=None
def upgrade():
    op.create_table("asset_certificates",sa.Column("id",postgresql.UUID(as_uuid=True),primary_key=True),sa.Column("asset_id",postgresql.UUID(as_uuid=True),sa.ForeignKey("assets.id",ondelete="CASCADE"),nullable=False),sa.Column("port",sa.Integer(),server_default="443",nullable=False),sa.Column("fingerprint",sa.String(255),nullable=False),sa.Column("subject",sa.Text()),sa.Column("issuer",sa.Text()),sa.Column("serial",sa.String(255)),sa.Column("not_before",sa.DateTime()),sa.Column("not_after",sa.DateTime()),sa.Column("is_current",sa.Boolean(),server_default=sa.true(),nullable=False),sa.Column("source",sa.String(50),server_default="httpx",nullable=False),sa.Column("first_seen",sa.DateTime(),server_default=sa.text("now()"),nullable=False),sa.Column("last_seen",sa.DateTime(),server_default=sa.text("now()"),nullable=False),sa.UniqueConstraint("asset_id","port","fingerprint",name="uq_asset_certificate_fingerprint"))
    op.create_index("ix_asset_certificates_asset_id","asset_certificates",["asset_id"]);op.create_index("ix_asset_certificates_not_after","asset_certificates",["not_after"])
def downgrade():op.drop_table("asset_certificates")
