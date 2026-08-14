import asyncio
import logging
import uuid
import os
import hashlib
from datetime import datetime

import dramatiq
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import AsyncSessionLocal, engine
from app.models.scan import ScanJob, ScanStatusEnum, ScanTypeEnum
from app.models.asset import Asset
from app.models.finding import Finding, FindingStatusEnum
from app.models.service import NetworkService
from app.models.security_event import SecurityEvent
from app.scanners.registry import registry
from app.services.risk_engine import calculate_risk
from app.services.cve_enrichment import enrich_finding

logger = logging.getLogger("scan_worker")

# Dramatiq with Redis broker
from dramatiq.brokers.redis import RedisBroker
redis_broker = RedisBroker(url=os.getenv("WORKER_REDIS_URL", "redis://127.0.0.1:6379/0"))
dramatiq.set_broker(redis_broker)


def _run_sync(coro):
    loop = asyncio.new_event_loop()
    try:
        async def run_and_dispose():
            try:
                return await coro
            finally:
                # Each Dramatiq message owns a fresh event loop. Dispose pooled
                # asyncpg connections before that loop is closed so a later
                # message can never inherit a connection bound to the old loop.
                await engine.dispose()
        return loop.run_until_complete(run_and_dispose())
    finally:
        loop.close()


async def _get_or_create_asset(db: AsyncSession, ip: str, hostname: str = "", mac: str = None,
                               os_guess: str = None, os_cpe: str = None, tags: dict = None) -> Asset:
    q = select(Asset).where(Asset.ip_address == ip)
    asset = (await db.execute(q)).scalar_one_or_none()
    if not asset:
        asset = Asset(ip_address=ip, hostname=hostname or "", mac_address=mac,
                      os_guess=os_guess, os_cpe=os_cpe, tags=tags)
        db.add(asset)
        await db.commit()
        await db.refresh(asset)
        db.add(SecurityEvent(event_type="new_asset", severity="medium", source_ip=ip,
            target=ip, title=f"Новое устройство в сети: {hostname or ip}",
            description="Устройство обнаружено впервые и ожидает классификации владельцем.",
            event_metadata={"mac": mac, "source": (tags or {}).get("source", "discovery")}))
    else:
        if hostname:
            asset.hostname = hostname
        if mac:
            asset.mac_address = mac
        if os_guess:
            asset.os_guess = os_guess
        if os_cpe:
            asset.os_cpe = os_cpe
        if tags:
            asset.tags = {**(asset.tags or {}), **tags}
        asset.last_seen = datetime.utcnow()
        await db.commit()
    for svc in (tags or {}).get("services", []):
        qsvc = select(NetworkService).where(NetworkService.asset_id == asset.id, NetworkService.protocol == svc.get("protocol", "tcp"), NetworkService.port == svc.get("port"))
        row = (await db.execute(qsvc)).scalar_one_or_none()
        if not row:
            row = NetworkService(asset_id=asset.id, protocol=svc.get("protocol", "tcp"), port=svc.get("port"), service=svc.get("service", "unknown"))
            db.add(row)
        row.service = svc.get("service", "unknown"); row.product = svc.get("product"); row.version = svc.get("version"); row.cpe = svc.get("cpe"); row.last_seen = datetime.utcnow()
        if svc.get("port") in (22, 5985, 5986, 161):
            asset.credential_status = "requested"
        if svc.get("port") in (22, 80, 443, 445, 3389, 5985, 5986):
            asset.device_type = "server" if (os_guess or "").lower().find("linux") >= 0 else "managed_host"
    await db.commit()
    return asset


@dramatiq.actor(max_retries=0, time_limit=7200000)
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
                                                       asset.mac_address, tags=asset.tags)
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
                                                       asset.mac_address, asset.os_guess, asset.os_cpe, asset.tags)
                        await db.commit()
                        break

            # 5. Run vulnerability scanners
            for scanner in scanners:
                # Discovery and fingerprinting already run their dedicated, bounded
                # Nmap phases above. Do not follow them with the expensive NSE
                # vulnerability sweep (ports 1-10000).
                if scanner.name == "nmap" and job.scan_type in (
                    ScanTypeEnum.discovery, ScanTypeEnum.fingerprint
                ):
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

                identity = "|".join([str(finding.asset_id or job.target), finding.scanner_engine or "", finding.title, ",".join(sorted(finding.cve_ids or []))])
                finding.fingerprint = hashlib.sha256(identity.encode("utf-8")).hexdigest()
                existing = (await db.execute(select(Finding).where(
                    Finding.fingerprint == finding.fingerprint,
                    Finding.status.notin_([FindingStatusEnum.resolved, FindingStatusEnum.verified])
                ).order_by(Finding.last_seen.desc()))).scalars().first()
                if existing:
                    existing.last_seen = datetime.utcnow()
                    existing.occurrence_count += 1
                    existing.risk_score = finding.risk_score
                    existing.evidence = finding.evidence or existing.evidence
                    existing.scan_id = scan_id
                else:
                    finding.first_seen = finding.last_seen = datetime.utcnow()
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
