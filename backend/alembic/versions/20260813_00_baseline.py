"""Initial XENO schema for clean installations."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20260813_00"
down_revision = None
branch_labels = None
depends_on = None

def upgrade():
    op.execute("CREATE TYPE criticality_enum AS ENUM ('low','medium','high','critical')")
    op.execute("CREATE TYPE scan_type_enum AS ENUM ('discovery','fingerprint','full','network_scan','web_scan','host_scan')")
    op.execute("CREATE TYPE scan_status_enum AS ENUM ('pending','running','completed','failed','cancelled')")
    op.execute("CREATE TYPE severity_enum AS ENUM ('info','low','medium','high','critical')")
    op.create_table("assets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("hostname", sa.String(255), server_default="", nullable=False),
        sa.Column("ip_address", sa.String(45), nullable=False, unique=True),
        sa.Column("mac_address", sa.String(17)), sa.Column("os_guess", sa.String(255)), sa.Column("os_cpe", sa.String(255)),
        sa.Column("criticality", postgresql.ENUM(name="criticality_enum", create_type=False), server_default="medium", nullable=False),
        sa.Column("first_seen", sa.DateTime(), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_seen", sa.DateTime(), server_default=sa.text("now()"), nullable=False), sa.Column("tags", postgresql.JSON()))
    op.create_table("scan_jobs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True), sa.Column("target", sa.String(255), nullable=False),
        sa.Column("scan_type", postgresql.ENUM(name="scan_type_enum", create_type=False), nullable=False),
        sa.Column("status", postgresql.ENUM(name="scan_status_enum", create_type=False), server_default="pending", nullable=False),
        sa.Column("started_at", sa.DateTime()), sa.Column("completed_at", sa.DateTime()),
        sa.Column("created_at", sa.DateTime(), server_default=sa.text("now()"), nullable=False),
        sa.Column("error_message", sa.String(2000)), sa.Column("config", postgresql.JSON()),
        sa.Column("findings_count", sa.Integer(), server_default="0", nullable=False))
    op.create_table("findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assets.id", ondelete="SET NULL")),
        sa.Column("title", sa.String(500), nullable=False), sa.Column("description", sa.Text(), server_default="", nullable=False),
        sa.Column("severity", postgresql.ENUM(name="severity_enum", create_type=False), nullable=False),
        sa.Column("cvss_score", sa.Float()), sa.Column("cvss_vector", sa.String(200)), sa.Column("epss_score", sa.Float()),
        sa.Column("kev_active", sa.Boolean(), server_default=sa.false(), nullable=False), sa.Column("cve_ids", postgresql.JSON()),
        sa.Column("cpe", sa.String(255)), sa.Column("scanner_engine", sa.String(50), server_default="", nullable=False),
        sa.Column("scanner_confidence", sa.Float(), server_default="0.8", nullable=False), sa.Column("risk_score", sa.Float()),
        sa.Column("evidence", sa.Text()), sa.Column("remediation", sa.Text()), sa.Column("ai_explanation", sa.Text()),
        sa.Column("ai_explanation_at", sa.DateTime()), sa.Column("created_at", sa.DateTime(), server_default=sa.text("now()"), nullable=False),
        sa.UniqueConstraint("scan_id", "title", name="uq_scan_title"))
    op.create_table("cve_details",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True), sa.Column("cve_id", sa.String(20), unique=True, nullable=False),
        sa.Column("cvss_score", sa.Float(), server_default="0", nullable=False), sa.Column("cvss_vector", sa.String(200), server_default="", nullable=False),
        sa.Column("epss_score", sa.Float(), server_default="0", nullable=False), sa.Column("kev_active", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("description", sa.Text(), server_default="", nullable=False), sa.Column("published_at", sa.DateTime()), sa.Column("modified_at", sa.DateTime()),
        sa.Column("references", postgresql.JSON()), sa.Column("fetched_at", sa.DateTime(), server_default=sa.text("now()"), nullable=False))
    op.create_table("network_services",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("protocol", sa.String(8), server_default="tcp", nullable=False), sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(20), server_default="open", nullable=False), sa.Column("service", sa.String(100), server_default="unknown", nullable=False),
        sa.Column("product", sa.String(255)), sa.Column("version", sa.String(100)), sa.Column("cpe", sa.String(255)),
        sa.Column("first_seen", sa.DateTime(), server_default=sa.text("now()"), nullable=False), sa.Column("last_seen", sa.DateTime(), server_default=sa.text("now()"), nullable=False),
        sa.Column("exposed", sa.Boolean(), server_default=sa.false(), nullable=False), sa.UniqueConstraint("asset_id", "protocol", "port", name="uq_asset_service"))
    op.create_index("ix_network_services_asset_id", "network_services", ["asset_id"])

def downgrade():
    for table in ("network_services", "cve_details", "findings", "scan_jobs", "assets"):
        op.drop_table(table)
    for enum in ("severity_enum", "scan_status_enum", "scan_type_enum", "criticality_enum"):
        op.execute(f"DROP TYPE IF EXISTS {enum}")
