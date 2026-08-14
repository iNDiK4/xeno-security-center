"""Add vulnerability definitions and governed risk exception requests."""
import hashlib
import uuid

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "20260815_14"
down_revision = "20260815_13"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "vulnerability_definitions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("key", sa.String(255), nullable=False),
        sa.Column("kind", sa.String(30), nullable=False),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("description", sa.Text(), server_default="", nullable=False),
        sa.Column("remediation", sa.Text(), server_default="", nullable=False),
        sa.Column("severity", sa.String(20), nullable=True),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("source", sa.String(80), server_default="scanner", nullable=False),
        sa.Column("references", postgresql.JSON(), nullable=True),
        sa.Column("source_metadata", postgresql.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(), server_default=sa.text("now()"), nullable=False),
        sa.UniqueConstraint("key", name="uq_vulnerability_definitions_key"),
    )
    for name in ("key", "kind", "severity"):
        op.create_index(f"ix_vulnerability_definitions_{name}", "vulnerability_definitions", [name])
    op.create_table(
        "finding_vulnerability_definitions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("definition_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("vulnerability_definitions.id", ondelete="CASCADE"), nullable=False),
        sa.Column("linked_at", sa.DateTime(), server_default=sa.text("now()"), nullable=False),
        sa.UniqueConstraint("finding_id", "definition_id", name="uq_finding_definition"),
    )
    op.create_index("ix_finding_vulnerability_definitions_finding_id", "finding_vulnerability_definitions", ["finding_id"])
    op.create_index("ix_finding_vulnerability_definitions_definition_id", "finding_vulnerability_definitions", ["definition_id"])
    op.create_table(
        "risk_exception_requests",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("status", sa.String(20), server_default="pending", nullable=False),
        sa.Column("requester", sa.String(150), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("reviewer", sa.String(150), nullable=True),
        sa.Column("review_note", sa.Text(), nullable=True),
        sa.Column("requested_at", sa.DateTime(), server_default=sa.text("now()"), nullable=False),
        sa.Column("reviewed_at", sa.DateTime(), nullable=True),
    )
    for name in ("finding_id", "status", "requester", "expires_at"):
        op.create_index(f"ix_risk_exception_requests_{name}", "risk_exception_requests", [name])

    bind = op.get_bind()
    definitions = {}
    cves = bind.execute(sa.text("SELECT cve_id, description, bdu_remediation, cvss_score FROM cve_details")).mappings()
    for row in cves:
        definition_id = uuid.uuid4(); key = row["cve_id"].upper(); definitions[key] = definition_id
        bind.execute(sa.text("""INSERT INTO vulnerability_definitions
            (id,key,kind,title,description,remediation,cvss_score,source,created_at,updated_at)
            VALUES (:id,:key,'cve',:key,:description,:remediation,:cvss,'nvd+bdu',now(),now())"""),
            {"id": definition_id, "key": key, "description": row["description"] or "", "remediation": row["bdu_remediation"] or "", "cvss": row["cvss_score"]})
    findings = bind.execute(sa.text("SELECT id, cve_ids, scanner_engine, title, description, remediation, severity::text, cvss_score FROM findings")).mappings()
    for row in findings:
        keys = [str(x).upper() for x in (row["cve_ids"] or []) if x]
        if not keys:
            digest = hashlib.sha256((row["title"] or "").strip().lower().encode()).hexdigest()[:20]
            keys = [f"scanner:{row['scanner_engine'] or 'unknown'}:{digest}"]
        for key in keys:
            definition_id = definitions.get(key)
            if not definition_id:
                definition_id = uuid.uuid4(); definitions[key] = definition_id
                bind.execute(sa.text("""INSERT INTO vulnerability_definitions
                    (id,key,kind,title,description,remediation,severity,cvss_score,source,created_at,updated_at)
                    VALUES (:id,:key,:kind,:title,:description,:remediation,:severity,:cvss,:source,now(),now())"""),
                    {"id": definition_id, "key": key, "kind": "cve" if key.startswith("CVE-") else "scanner",
                     "title": key if key.startswith("CVE-") else row["title"], "description": row["description"] or "",
                     "remediation": row["remediation"] or "", "severity": row["severity"], "cvss": row["cvss_score"],
                     "source": "finding-backfill"})
            bind.execute(sa.text("""INSERT INTO finding_vulnerability_definitions (id,finding_id,definition_id,linked_at)
                VALUES (:id,:finding_id,:definition_id,now()) ON CONFLICT DO NOTHING"""),
                {"id": uuid.uuid4(), "finding_id": row["id"], "definition_id": definition_id})


def downgrade():
    op.drop_table("risk_exception_requests")
    op.drop_table("finding_vulnerability_definitions")
    op.drop_table("vulnerability_definitions")

