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


async def _fetch_cve_detail(cve_id: str) -> CVEDetail | None:
    detail = CVEDetail(cve_id=cve_id)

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
                    metrics = cve.get("metrics", {})
                    # CVSS v3.1
                    cvss31 = metrics.get("cvssMetricV31", [])
                    if cvss31:
                        m = cvss31[0].get("cvssData", {})
                        detail.cvss_score = m.get("baseScore", 0.0)
                        detail.cvss_vector = m.get("vectorString", "")
                    elif metrics.get("cvssMetricV30", []):
                        m = metrics["cvssMetricV30"][0].get("cvssData", {})
                        detail.cvss_score = m.get("baseScore", 0.0)
                        detail.cvss_vector = m.get("vectorString", "")
                    elif metrics.get("cvssMetricV2", []):
                        m = metrics["cvssMetricV2"][0].get("cvssData", {})
                        detail.cvss_score = m.get("baseScore", 0.0)
                        detail.cvss_vector = m.get("vectorString", "")

                    # Description
                    descs = cve.get("descriptions", [])
                    for d in descs:
                        if d.get("lang") == "en":
                            detail.description = d.get("value", "")
                            break

                    detail.published_at = _parse_nvd_datetime(cve.get("published"))
                    detail.modified_at = _parse_nvd_datetime(cve.get("lastModified"))
                    detail.references = [r.get("url") for r in cve.get("references", [])]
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
                    detail.epss_score = float(epss_data[0].get("epss", 0.0))
    except Exception as e:
        logger.error(f"EPSS fetch error for {cve_id}: {e}")

    # Check CISA KEV
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(KEV_BASE)
            if resp.status_code == 200:
                data = resp.json()
                for vuln in data.get("vulnerabilities", []):
                    if vuln.get("cveID", "") == cve_id:
                        detail.kev_active = True
                        break
    except Exception as e:
        logger.error(f"KEV fetch error: {e}")

    detail.fetched_at = datetime.utcnow()
    return detail
