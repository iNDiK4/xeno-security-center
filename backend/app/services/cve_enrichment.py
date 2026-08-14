import logging
import time
from datetime import datetime, timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.cve_cache import CVEDetail
from app.models.finding import Finding
from app.config import settings

logger = logging.getLogger(__name__)
NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_BASE = "https://api.first.org/data/v1/epss"
KEV_BASE = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Cache TTL: 24 hours
CACHE_TTL = timedelta(hours=24)


def _parse_nvd_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
    except (TypeError, ValueError):
        logger.warning("Invalid NVD datetime: %r", value)
        return None


def _best_cvss(metrics: dict) -> tuple[float, str, str] | None:
    """Prefer CVSS v4, then 3.1/3.0/2 while preserving the scoring version."""
    for key, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                         ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        values = metrics.get(key) or []
        if values:
            data = values[0].get("cvssData") or {}
            return float(data.get("baseScore") or 0), data.get("vectorString") or "", version
    return None


def _apply_nvd_record(detail: CVEDetail, cve: dict) -> None:
    best = _best_cvss(cve.get("metrics") or {})
    if best:
        detail.cvss_score, detail.cvss_vector, detail.cvss_version = best
    descriptions = cve.get("descriptions") or []
    detail.description = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
    detail.published_at = _parse_nvd_datetime(cve.get("published"))
    detail.modified_at = _parse_nvd_datetime(cve.get("lastModified"))
    detail.references = [r.get("url") for r in cve.get("references", []) if r.get("url")]
    detail.source_metadata = {**(detail.source_metadata or {}), "nvd_status": cve.get("vulnStatus"), "nvd_source": cve.get("sourceIdentifier")}


def _apply_epss_record(detail: CVEDetail, record: dict) -> None:
    detail.epss_score = float(record.get("epss") or 0)
    detail.epss_percentile = float(record.get("percentile") or 0)


def _apply_kev_record(detail: CVEDetail, record: dict) -> None:
    detail.kev_active = True
    detail.kev_date_added = _parse_nvd_datetime(record.get("dateAdded"))
    detail.kev_due_date = _parse_nvd_datetime(record.get("dueDate"))
    detail.kev_required_action = record.get("requiredAction")
    detail.known_ransomware_use = record.get("knownRansomwareCampaignUse")


async def enrich_finding(finding: Finding, db: AsyncSession) -> Finding:
    """Enrich a finding with CVE data from NVD, EPSS, and CISA KEV."""
    cve_ids = finding.cve_ids or []
    if not cve_ids:
        return finding

    for cve_id in cve_ids:
        cached = await _get_cached(cve_id, db)
        if cached:
            _apply_cached(finding, cached)
        else:
            detail = await _fetch_cve_detail(cve_id)
            if detail:
                db.add(detail)
                _apply_cached(finding, detail)

    return finding


async def _get_cached(cve_id: str, db: AsyncSession) -> CVEDetail | None:
    q = select(CVEDetail).where(CVEDetail.cve_id == cve_id)
    cached = (await db.execute(q)).scalar_one_or_none()
    if cached and datetime.utcnow() - cached.fetched_at < CACHE_TTL:
        return cached
    return None


def _apply_cached(finding: Finding, cached: CVEDetail):
    if cached.cvss_score:
        finding.cvss_score = cached.cvss_score
    if cached.cvss_vector:
        finding.cvss_vector = cached.cvss_vector
    if cached.epss_score:
        finding.epss_score = cached.epss_score
    if cached.kev_active:
        finding.kev_active = True


async def fetch_kev_index() -> dict[str, dict]:
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(KEV_BASE)
            response.raise_for_status()
            return {row.get("cveID"): row for row in response.json().get("vulnerabilities", []) if row.get("cveID")}
    except Exception as exc:
        logger.error("KEV catalog fetch error: %s", exc)
        return {}


async def _fetch_cve_detail(cve_id: str, kev_index: dict[str, dict] | None = None) -> CVEDetail | None:
    # Explicit values are required when this transient object is used as an
    # update DTO: SQLAlchemy column defaults are applied only during INSERT.
    detail = CVEDetail(cve_id=cve_id, cvss_score=0.0, cvss_vector="",
                       epss_score=0.0, kev_active=False, description="")

    # Fetch from NVD
    try:
        headers = {}
        if settings.NVD_API_KEY:
            headers["apiKey"] = settings.NVD_API_KEY
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(f"{NVD_BASE}?cveId={cve_id}", headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                vulns = data.get("vulnerabilities", [])
                if vulns:
                    cve = vulns[0].get("cve", {})
                    _apply_nvd_record(detail, cve)
    except Exception as e:
        logger.error(f"NVD fetch error for {cve_id}: {e}")

    # Fetch EPSS
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(f"{EPSS_BASE}?cve={cve_id}")
            if resp.status_code == 200:
                data = resp.json()
                epss_data = data.get("data", [])
                if epss_data:
                    _apply_epss_record(detail, epss_data[0])
    except Exception as e:
        logger.error(f"EPSS fetch error for {cve_id}: {e}")

    # Check CISA KEV. Batch refresh passes a pre-fetched catalog to avoid
    # downloading the full feed once per CVE.
    if kev_index is not None:
        if cve_id in kev_index: _apply_kev_record(detail, kev_index[cve_id])
    else:
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(KEV_BASE)
                if resp.status_code == 200:
                    data = resp.json()
                    for vuln in data.get("vulnerabilities", []):
                        if vuln.get("cveID", "") == cve_id:
                            _apply_kev_record(detail, vuln)
                            break
        except Exception as e:
            logger.error(f"KEV fetch error: {e}")

    detail.fetched_at = datetime.utcnow()
    return detail
