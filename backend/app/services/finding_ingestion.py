"""Canonical finding ingestion, cross-engine correlation and lifecycle."""
import hashlib
import json
from datetime import datetime
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.finding import Finding, FindingSource, FindingHistory, FindingStatusEnum
from app.models.vulnerability_definition import VulnerabilityDefinition, FindingVulnerabilityDefinition
from app.models.asset import ExposureChange
from app.services.remediation import default_due_at
from app.services.notifications import enqueue_event


def canonical_key(finding: Finding, target: str = "") -> str:
    cves = sorted({c.upper() for c in (finding.cve_ids or []) if c})
    identity = {
        "asset": str(finding.asset_id or target),
        "cves": cves,
        "cpe": (finding.cpe or "").lower(),
        "title": "" if cves else " ".join(finding.title.lower().split()),
    }
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()


def priority_for(finding: Finding) -> str:
    risk = finding.risk_score or 0
    if finding.kev_active or risk >= 8.5: return "P1"
    if risk >= 7: return "P2"
    if risk >= 4: return "P3"
    return "P4"

def observation_outcome(status: FindingStatusEnum):
    if status in (FindingStatusEnum.fixed,FindingStatusEnum.resolved,FindingStatusEnum.verified):
        return FindingStatusEnum.resurfaced,"resurfaced"
    return status,"observed"


async def link_vulnerability_definitions(db: AsyncSession, canonical: Finding, observed: Finding) -> None:
    """Link a canonical finding to reusable CVE or scanner definitions."""
    keys = sorted({str(c).upper() for c in (observed.cve_ids or []) if c})
    if not keys:
        title_digest = hashlib.sha256(" ".join(observed.title.lower().split()).encode()).hexdigest()[:20]
        keys = [f"scanner:{observed.scanner_engine or 'unknown'}:{title_digest}"]
    for key in keys:
        definition = await db.scalar(select(VulnerabilityDefinition).where(VulnerabilityDefinition.key == key))
        if definition is None:
            definition = VulnerabilityDefinition(
                key=key,
                kind="cve" if key.startswith("CVE-") else "scanner",
                title=key if key.startswith("CVE-") else observed.title,
                description=observed.description or "",
                remediation=observed.remediation or "",
                severity=observed.severity.value,
                cvss_score=observed.cvss_score,
                source=observed.scanner_engine or "scanner",
                source_metadata={"first_finding_id": str(canonical.id)},
            )
            db.add(definition); await db.flush()
        link = await db.scalar(select(FindingVulnerabilityDefinition.id).where(
            FindingVulnerabilityDefinition.finding_id == canonical.id,
            FindingVulnerabilityDefinition.definition_id == definition.id,
        ))
        if not link:
            db.add(FindingVulnerabilityDefinition(finding_id=canonical.id, definition_id=definition.id))


async def ingest_finding(db: AsyncSession, finding: Finding, *, scan_id, target: str) -> Finding:
    now = datetime.utcnow()
    key = canonical_key(finding, target)
    existing = (await db.execute(select(Finding).where(Finding.canonical_key == key)
        .order_by(Finding.last_seen.desc()))).scalars().first()
    event = "created"
    if existing:
        existing.status,event=observation_outcome(existing.status)
        existing.last_seen = now
        existing.occurrence_count += 1
        existing.scan_id = scan_id
        existing.risk_score = max(existing.risk_score or 0, finding.risk_score or 0)
        existing.scanner_confidence = max(existing.scanner_confidence, finding.scanner_confidence)
        existing.evidence = finding.evidence or existing.evidence
        existing.remediation = finding.remediation or existing.remediation
        canonical = existing
    else:
        finding.scan_id = scan_id
        finding.canonical_key = key
        finding.fingerprint = key  # compatibility for existing API/filtering
        finding.first_seen = finding.last_seen = now
        finding.priority = priority_for(finding)
        finding.due_at = finding.due_at or default_due_at(finding.severity.value, now)
        finding.verification_status = "confirmed" if finding.scanner_confidence >= .95 else "likely" if finding.scanner_confidence >= .75 else "unverified"
        db.add(finding); await db.flush(); canonical = finding

    source_id = str((getattr(finding, "evidence", None) or "")[:120])
    source = (await db.execute(select(FindingSource).where(
        FindingSource.finding_id == canonical.id,
        FindingSource.engine == (finding.scanner_engine or "unknown"),
        FindingSource.external_id == source_id))).scalar_one_or_none()
    if source is None:
        db.add(FindingSource(finding_id=canonical.id, scan_id=scan_id,
            engine=finding.scanner_engine or "unknown", external_id=source_id,
            confidence=finding.scanner_confidence,
            raw_evidence={"text": finding.evidence, "title": finding.title}))
        canonical.source_count = (canonical.source_count or 0) + (1 if existing else 0)
    await link_vulnerability_definitions(db, canonical, finding)
    db.add(FindingHistory(finding_id=canonical.id, event=event,
        details={"scan_id": str(scan_id), "engine": finding.scanner_engine}))
    if event in ("created", "resurfaced"):
        if canonical.asset_id:
            db.add(ExposureChange(asset_id=canonical.asset_id,change_type="vulnerability_resurfaced" if event=="resurfaced" else "vulnerability_discovered",severity=canonical.severity.value,field="finding",new_value=canonical.title,source=canonical.scanner_engine or "scanner",scan_id=scan_id,details={"finding_id":str(canonical.id),"priority":canonical.priority,"risk_score":canonical.risk_score}))
        await enqueue_event(db, f"finding.{event}", canonical.severity.value, {
            "finding_id": str(canonical.id), "asset_id": str(canonical.asset_id) if canonical.asset_id else None,
            "scan_id": str(scan_id), "title": canonical.title, "risk_score": canonical.risk_score,
            "priority": canonical.priority, "engine": canonical.scanner_engine,
        })
    return canonical
