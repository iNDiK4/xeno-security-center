"""Add normalized inventory, evidence, lifecycle and engine execution records.

Additive migration: legacy IP and scanner fields remain for compatibility.
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20260814_04"
down_revision = "20260814_03"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("assets", sa.Column("display_name", sa.String(255), nullable=True))
    op.add_column("assets", sa.Column("owner", sa.String(255), nullable=True))
    op.add_column("assets", sa.Column("business_unit", sa.String(255), nullable=True))
    op.add_column("assets", sa.Column("environment", sa.String(30), nullable=True))
    op.add_column("assets", sa.Column("internet_exposed", sa.Boolean(), server_default=sa.false(), nullable=False))
    op.add_column("assets", sa.Column("identity_confidence", sa.Float(), server_default="0.5", nullable=False))

    op.create_table("asset_identities",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", sa.String(30), nullable=False), sa.Column("value", sa.String(500), nullable=False),
        sa.Column("source", sa.String(50), server_default="unknown", nullable=False),
        sa.Column("confidence", sa.Float(), server_default="0.5", nullable=False),
        sa.Column("first_seen", sa.DateTime(), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_seen", sa.DateTime(), server_default=sa.text("now()"), nullable=False),
        sa.UniqueConstraint("kind", "value", name="uq_asset_identity_kind_value"))
    op.create_index("ix_asset_identities_asset_id", "asset_identities", ["asset_id"])
    op.create_index("ix_asset_identities_kind", "asset_identities", ["kind"])
    op.create_table("asset_observations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source", sa.String(50), nullable=False),
        sa.Column("observed_at", sa.DateTime(), server_default=sa.text("now()"), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("payload", postgresql.JSON(), nullable=True))
    op.create_index("ix_asset_observations_asset_id", "asset_observations", ["asset_id"])
    op.create_index("ix_asset_observations_observed_at", "asset_observations", ["observed_at"])

    op.add_column("scan_jobs", sa.Column("progress", sa.Integer(), server_default="0", nullable=False))
    op.add_column("scan_jobs", sa.Column("phase", sa.String(80), nullable=True))
    op.add_column("scan_jobs", sa.Column("degraded", sa.Boolean(), server_default=sa.false(), nullable=False))
    op.create_table("scan_engine_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("engine", sa.String(50), nullable=False), sa.Column("status", sa.String(30), server_default="pending", nullable=False),
        sa.Column("progress", sa.Integer(), server_default="0", nullable=False), sa.Column("external_id", sa.String(255), nullable=True),
        sa.Column("started_at", sa.DateTime(), nullable=True), sa.Column("completed_at", sa.DateTime(), nullable=True),
        sa.Column("error_message", sa.String(2000), nullable=True), sa.Column("findings_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("metadata_json", postgresql.JSON(), nullable=True))
    op.create_index("ix_scan_engine_runs_scan_id", "scan_engine_runs", ["scan_id"])

    op.execute("ALTER TYPE finding_status_enum ADD VALUE IF NOT EXISTS 'fixed'")
    op.execute("ALTER TYPE finding_status_enum ADD VALUE IF NOT EXISTS 'resurfaced'")
    for column in (
        sa.Column("verification_status", sa.String(30), server_default="unverified", nullable=False),
        sa.Column("priority", sa.String(4), server_default="P4", nullable=False),
        sa.Column("canonical_key", sa.String(64), nullable=True),
        sa.Column("source_count", sa.Integer(), server_default="1", nullable=False),
        sa.Column("accepted_until", sa.DateTime(), nullable=True),
        sa.Column("accepted_reason", sa.Text(), nullable=True),
        sa.Column("accepted_by", sa.String(255), nullable=True),
    ): op.add_column("findings", column)
    op.create_index("ix_findings_canonical_key", "findings", ["canonical_key"])
    op.create_table("finding_sources",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("engine", sa.String(50), nullable=False), sa.Column("external_id", sa.String(255), server_default="", nullable=False),
        sa.Column("confidence", sa.Float(), server_default="0.5", nullable=False), sa.Column("quality_score", sa.Float(), nullable=True),
        sa.Column("raw_evidence", postgresql.JSON(), nullable=True), sa.Column("observed_at", sa.DateTime(), server_default=sa.text("now()"), nullable=False),
        sa.UniqueConstraint("finding_id", "engine", "external_id", name="uq_finding_source"))
    op.create_index("ix_finding_sources_finding_id", "finding_sources", ["finding_id"])
    op.create_table("finding_history",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("event", sa.String(40), nullable=False), sa.Column("actor", sa.String(255), server_default="system", nullable=False),
        sa.Column("details", postgresql.JSON(), nullable=True), sa.Column("occurred_at", sa.DateTime(), server_default=sa.text("now()"), nullable=False))
    op.create_index("ix_finding_history_finding_id", "finding_history", ["finding_id"])
    op.execute("""INSERT INTO asset_identities (id, asset_id, kind, value, source, confidence, first_seen, last_seen)
        SELECT gen_random_uuid(), id, 'ip', ip_address, 'legacy-backfill', 0.6, first_seen, last_seen FROM assets
        ON CONFLICT (kind, value) DO NOTHING""")


def downgrade():
    op.drop_table("finding_history"); op.drop_table("finding_sources")
    op.drop_index("ix_findings_canonical_key", table_name="findings")
    for name in ("accepted_by", "accepted_reason", "accepted_until", "source_count", "canonical_key", "priority", "verification_status"):
        op.drop_column("findings", name)
    op.drop_table("scan_engine_runs")
    for name in ("degraded", "phase", "progress"): op.drop_column("scan_jobs", name)
    op.drop_table("asset_observations"); op.drop_table("asset_identities")
    for name in ("identity_confidence", "internet_exposed", "environment", "business_unit", "owner", "display_name"):
        op.drop_column("assets", name)
