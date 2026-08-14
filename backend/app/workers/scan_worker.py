import asyncio
import logging
import uuid
from datetime import datetime

import dramatiq
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import AsyncSessionLocal
from app.models.scan import ScanJob, ScanStatusEnum, ScanTypeEnum
from app.models.asset import Asset
from app.models.finding import Finding
from app.scanners.registry import registry
from app.services.risk_engine import calculate_risk
from app.services.cve_enrichment import enrich_finding

logger = logging.getLogger("scan_worker")

# Dramatiq with Redis broker
from dramatiq.brokers.redis import RedisBroker
redis_broker = RedisBroker(url="redis://redis:6379/0")
dramatiq.set_broker(redis_broker)


def _run_sync(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


async def _get_or_create_asset(db: AsyncSession, ip: str, hostname: str = "", mac: str = None,
                               os_guess: str = None, os_cpe: str = None) -> Asset:
    q = select(Asset).where(Asset.ip_address == ip)
    asset = (await db.execute(q)).scalar_one_or_none()
    if not asset:
        asset = Asset(ip_address=ip, hostname=hostname or "", mac_address=mac,
                      os_guess=os_guess, os_cpe=os_cpe)
        db.add(asset)
        await db.commit()
        await db.refresh(asset)
    else:
        if hostname:
            asset.hostname = hostname
        if mac:
            asset.mac_address = mac
        if os_guess:
            asset.os_guess = os_guess
        if os_cpe:
            asset.os_cpe = os_cpe
        asset.last_seen = datetime.utcnow()
        await db.commit()
    return asset


@dramatiq.actor(max_retries=0, time_limit=3600000)
def run_scan_task(scan_id_str: str):
    """Main scan worker task. Orchestrates the full scan pipeline."""
    _run_sync(_run_scan(scan_id_str))


async def _run_scan(scan_id_str: str):
    scan_id = uuid.UUID(scan_id_str)
    async with AsyncSessionLocal() as db:
        # 1. Load scan job
        job = (await db.execute(select(ScanJob).where(ScanJob.id == scan_id))).scalar_one_or_none()
        if not job:
            logger.error(f"Scan {scan_id} not found")
            return

        job.status = ScanStatusEnum.running
        job.started_at = datetime.utcnow()
        await db.commit()

        try:
            # 2. Get scanners for this scan type
            scanners = registry.get_scanners_for_type(job.scan_type)
            all_findings = []

            # 3. Discovery phase
            if job.scan_type in (ScanTypeEnum.discovery, ScanTypeEnum.full,
                                 ScanTypeEnum.network_scan, ScanTypeEnum.host_scan):
                for scanner in scanners:
                    if scanner.name == "nmap":
                        assets = await scanner.discover(job.target)
                        for asset in assets:
                            await _get_or_create_asset(db, asset.ip_address, asset.hostname,
                                                       asset.mac_address)
                        await db.commit()
                        break

            # 4. Fingerprint phase
            if job.scan_type in (ScanTypeEnum.fingerprint, ScanTypeEnum.full,
                                 ScanTypeEnum.host_scan):
                for scanner in scanners:
                    if scanner.name == "nmap":
                        assets = await scanner.fingerprint(job.target)
                        for asset in assets:
                            await _get_or_create_asset(db, asset.ip_address, asset.hostname,
                                                       asset.mac_address, asset.os_guess, asset.os_cpe)
                        await db.commit()
                        break

            # 5. Run vulnerability scanners
            for scanner in scanners:
                if scanner.name == "nmap" and job.scan_type == ScanTypeEnum.discovery:
                    continue
                findings = await scanner.scan(job.target, job.scan_type.value, job.config)
                all_findings.extend(findings)

            # 6. Normalize, enrich, calculate risk, store
            for finding in all_findings:
                finding.scan_id = scan_id

                # Try to match asset
                if job.scan_type != ScanTypeEnum.web_scan:
                    q = select(Asset).where(Asset.ip_address == job.target)
                    asset = (await db.execute(q)).scalar_one_or_none()
                    if not asset:
                        # Try finding any asset from the target
                        q = select(Asset).where(Asset.ip_address.ilike(f"%{job.target.split('/')[0]}%"))
                        asset = (await db.execute(q)).scalars().first()
                    if asset:
                        finding.asset_id = asset.id

                # Enrich CVE data
                await enrich_finding(finding, db)

                # Calculate risk
                asset_for_risk = None
                if finding.asset_id:
                    asset_for_risk = (await db.execute(
                        select(Asset).where(Asset.id == finding.asset_id)
                    )).scalar_one_or_none()
                finding.risk_score = calculate_risk(finding, asset_for_risk)

                db.add(finding)

            await db.commit()

            # 7. Update job status
            job.status = ScanStatusEnum.completed
            job.completed_at = datetime.utcnow()
            job.findings_count = len(all_findings)
            await db.commit()

            logger.info(f"Scan {scan_id} completed with {len(all_findings)} findings")

        except Exception as e:
            logger.exception(f"Scan {scan_id} failed: {e}")
            job.status = ScanStatusEnum.failed
            job.error_message = str(e)[:2000]
            job.completed_at = datetime.utcnow()
            await db.commit()
