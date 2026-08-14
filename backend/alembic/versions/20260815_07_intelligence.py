"""Expand vulnerability intelligence provenance and CVSS v4 support."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
revision = "20260815_07"
down_revision = "20260815_06"
branch_labels = None
depends_on = None

def upgrade():
    op.add_column("findings", sa.Column("risk_factors", postgresql.JSON(), nullable=True))
    for column in (
        sa.Column("cvss_version", sa.String(10), nullable=True),
        sa.Column("epss_percentile", sa.Float(), nullable=True),
        sa.Column("kev_date_added", sa.DateTime(), nullable=True),
        sa.Column("kev_due_date", sa.DateTime(), nullable=True),
        sa.Column("kev_required_action", sa.Text(), nullable=True),
        sa.Column("known_ransomware_use", sa.String(30), nullable=True),
        sa.Column("bdu_id", sa.String(30), nullable=True),
        sa.Column("bdu_description", sa.Text(), nullable=True),
        sa.Column("bdu_remediation", sa.Text(), nullable=True),
        sa.Column("bdu_source_url", sa.String(1000), nullable=True),
        sa.Column("bdu_fetched_at", sa.DateTime(), nullable=True),
        sa.Column("source_metadata", postgresql.JSON(), nullable=True),
    ): op.add_column("cve_details", column)
    op.create_index("ix_cve_details_bdu_id", "cve_details", ["bdu_id"])

def downgrade():
    op.drop_column("findings", "risk_factors")
    op.drop_index("ix_cve_details_bdu_id", table_name="cve_details")
    for name in ("source_metadata","bdu_fetched_at","bdu_source_url","bdu_remediation","bdu_description","bdu_id","known_ransomware_use","kev_required_action","kev_due_date","kev_date_added","epss_percentile","cvss_version"):
        op.drop_column("cve_details", name)
