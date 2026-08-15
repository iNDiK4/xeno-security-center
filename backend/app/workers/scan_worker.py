import asyncio
import logging
import uuid
import os
import hashlib
import ipaddress
from datetime import datetime

import dramatiq
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import AsyncSessionLocal, engine
from app.models.scan import ScanJob, ScanStatusEnum, ScanTypeEnum, ScanEngineRun, ScanPolicy, ScanCoverage
from app.models.asset import Asset, AssetSoftware, ExposureChange
from app.models.finding import Finding, FindingStatusEnum
from app.models.service import NetworkService
from app.models.security_event import SecurityEvent
from app.scanners.registry import registry
from app.services.risk_engine import calculate_risk
from app.services.cve_enrichment import enrich_finding
from app.services.asset_resolver import resolve_asset
from app.services.finding_ingestion import ingest_finding
from app.services.scan_artifacts import persist_artifact
from app.scanners.base import ScannerSkipped, ScannerCancelled
from app.services.notifications import enqueue_event
from app.services.revalidation import evaluate_revalidation
from app.services.certificate_inventory import ingest_httpx_certificate,parse_httpx_certificate

logger = logging.getLogger("scan_worker")

# Dramatiq with Redis broker
from dramatiq.brokers.redis import RedisBroker
redis_broker = RedisBroker(url=os.getenv("WORKER_REDIS_URL", "redis://127.0.0.1:6379/0"))
dramatiq.set_broker(redis_broker)

def missing_open_services(existing_keys:set[tuple[str,int]],observed_keys:set[tuple[str,int]],inventory_complete:bool):
    return existing_keys-observed_keys if inventory_complete else set()

def missing_assets(candidate_ids:set,observed_ids:set,discovery_complete:bool):
    return candidate_ids-observed_ids if discovery_complete and observed_ids else set()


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
                               os_guess: str = None, os_cpe: str = None, tags: dict = None,
                               scan_id=None) -> Asset:
    asset, created = await resolve_asset(db, ip=ip, hostname=hostname, mac=mac,
        source=(tags or {}).get("source", "discovery"), scan_id=scan_id, payload=tags)
    if created:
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
    asset.os_guess = os_guess or asset.os_guess
    asset.os_cpe = os_cpe or asset.os_cpe
    asset.tags = {**(asset.tags or {}), **(tags or {})}
    observed_services=set()
    for svc in (tags or {}).get("services", []):
        observed_key=(svc.get("protocol", "tcp"),svc.get("port"));observed_services.add(observed_key)
        qsvc = select(NetworkService).where(NetworkService.asset_id == asset.id, NetworkService.protocol == svc.get("protocol", "tcp"), NetworkService.port == svc.get("port"))
        row = (await db.execute(qsvc)).scalar_one_or_none()
        service_is_new=row is None
        if not row:
            row = NetworkService(asset_id=asset.id, protocol=svc.get("protocol", "tcp"), port=svc.get("port"), service=svc.get("service", "unknown"))
            db.add(row)
            db.add(ExposureChange(asset_id=asset.id, change_type="service_opened",
                severity="high" if svc.get("port") in (21, 22, 23, 445, 2375, 3389, 5985) else "medium",
                field="network_service", new_value=f'{svc.get("port")}/{svc.get("protocol", "tcp")}',
                source=(tags or {}).get("source", "nmap"), scan_id=scan_id,
                details={"service":svc.get("service"),"product":svc.get("product"),"version":svc.get("version")}))
        elif row.state!="open":
            db.add(ExposureChange(asset_id=asset.id,change_type="service_opened",severity="medium",field="network_service",old_value="closed",new_value=f'{row.port}/{row.protocol}',source=(tags or {}).get("source","nmap"),scan_id=scan_id,details={"reopened":True}))
        old_version=f"{row.product or row.service} {row.version or ''}".strip()
        new_version=f"{svc.get('product') or svc.get('service','unknown')} {svc.get('version') or ''}".strip()
        if not service_is_new and row.state=="open" and old_version!=new_version:
            db.add(ExposureChange(asset_id=asset.id,change_type="service_version_changed",severity="medium",field="service_version",old_value=old_version,new_value=new_version,source=(tags or {}).get("source","nmap"),scan_id=scan_id))
        row.state="open";row.service = svc.get("service", "unknown"); row.product = svc.get("product"); row.version = svc.get("version"); row.cpe = svc.get("cpe"); row.last_seen = datetime.utcnow()
        if svc.get("product"):
            software = (await db.execute(select(AssetSoftware).where(AssetSoftware.asset_id==asset.id,
                AssetSoftware.name==svc.get("product"), AssetSoftware.version==(svc.get("version") or "")))).scalar_one_or_none()
            if software is None:
                previous=(await db.execute(select(AssetSoftware).where(AssetSoftware.asset_id==asset.id,AssetSoftware.name==svc.get("product")).order_by(AssetSoftware.last_seen.desc()))).scalars().first()
                db.add(AssetSoftware(asset_id=asset.id,name=svc.get("product"),version=svc.get("version") or "",
                    cpe=svc.get("cpe"),source=(tags or {}).get("source","nmap")))
                db.add(ExposureChange(asset_id=asset.id,change_type="software_version_changed" if previous else "software_added",severity="medium" if previous else "info",field="software",old_value=f"{previous.name} {previous.version}" if previous else None,new_value=f"{svc.get('product')} {svc.get('version') or ''}".strip(),source=(tags or {}).get("source","nmap"),scan_id=scan_id,details={"cpe":svc.get("cpe")}))
            else: software.last_seen=datetime.utcnow()
        if svc.get("port") in (22, 5985, 5986, 161):
            asset.credential_status = "requested"
        if svc.get("port") in (22, 80, 443, 445, 3389, 5985, 5986):
            asset.device_type = "server" if (os_guess or "").lower().find("linux") >= 0 else "managed_host"
    if (tags or {}).get("service_inventory_complete"):
        open_rows=(await db.execute(select(NetworkService).where(NetworkService.asset_id==asset.id,NetworkService.state=="open"))).scalars().all()
        missing=missing_open_services({(x.protocol,x.port) for x in open_rows},observed_services,True)
        for row in open_rows:
            if (row.protocol,row.port) in missing:
                row.state="closed";row.last_seen=datetime.utcnow()
                db.add(ExposureChange(asset_id=asset.id,change_type="service_closed",severity="info",field="network_service",old_value=f"{row.port}/{row.protocol}",new_value="closed",source=(tags or {}).get("source","nmap"),scan_id=scan_id,details={"last_product":row.product,"last_version":row.version}))
    await db.commit()
    return asset


@dramatiq.actor(max_retries=0, time_limit=21600000)
def run_scan_task(scan_id_str: str):
    """Main scan worker task. Orchestrates the full scan pipeline."""
    _run_sync(_run_scan(scan_id_str))


async def _run_scan(scan_id_str: str):
    scan_id = uuid.UUID(scan_id_str)
    async with AsyncSessionLocal() as db:
        # Atomically claim the pending row. Duplicate broker deliveries become no-ops.
        claimed=(await db.execute(update(ScanJob).where(
            ScanJob.id==scan_id,ScanJob.status==ScanStatusEnum.pending
        ).values(status=ScanStatusEnum.running,started_at=datetime.utcnow(),progress=1,
                 phase="initializing",dispatch_error=None).returning(ScanJob.id))).scalar_one_or_none()
        await db.commit()
        if not claimed:
            logger.info("Scan %s was already claimed or is no longer pending",scan_id)
            return
        job = (await db.execute(select(ScanJob).where(ScanJob.id == scan_id))).scalar_one_or_none()
        if not job:
            logger.error(f"Scan {scan_id} not found")
            return

        try:
            # 2. Get scanners for this scan type
            policy=(await db.execute(select(ScanPolicy).where(ScanPolicy.id==job.policy_id,ScanPolicy.enabled.is_(True)))).scalar_one_or_none() if job.policy_id else None
            scanners=[registry.get(name) for name in policy.engines] if policy else registry.get_scanners_for_type(job.scan_type)
            policy_config=dict(policy.engine_config or {}) if policy else {}
            async def task_is_active(_progress=0,_external_id=""):
                await db.refresh(job)
                return job.status != ScanStatusEnum.cancelled
            for scanner in scanners: scanner.cancellation_callback=task_is_active
            all_findings = []
            discovered_count = 0

            # 3. Discovery phase
            if job.scan_type in (ScanTypeEnum.discovery, ScanTypeEnum.full,
                                 ScanTypeEnum.network_scan, ScanTypeEnum.host_scan):
                for scanner in scanners:
                    if scanner.name == "nmap":
                        candidates=set()
                        try:
                            network=ipaddress.ip_network(job.target,strict=False)
                            known=(await db.execute(select(Asset).where(Asset.archived_at.is_(None),Asset.lifecycle_status=="active"))).scalars().all()
                            candidates={row.id for row in known if ipaddress.ip_address(row.ip_address) in network}
                        except ValueError:pass
                        assets = await scanner.discover(job.target)
                        discovered_count=len(assets)
                        observed=set()
                        for asset in assets:
                            resolved=await _get_or_create_asset(db, asset.ip_address, asset.hostname,
                                                       asset.mac_address, tags=asset.tags, scan_id=scan_id);observed.add(resolved.id)
                        missing=missing_assets(candidates,observed,True)
                        for missing_id in missing:
                            row=await db.get(Asset,missing_id);row.lifecycle_status="missing"
                            db.add(ExposureChange(asset_id=row.id,change_type="asset_disappeared",severity="medium",field="lifecycle_status",old_value="active",new_value="missing",source="nmap-discovery",scan_id=scan_id))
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
                                                       asset.mac_address, asset.os_guess, asset.os_cpe, asset.tags, scan_id=scan_id)
                        await db.commit()
                        break

            # 5. Run vulnerability scanners
            engine_failures = []
            for index, scanner in enumerate(scanners):
                # Discovery and fingerprinting already run their dedicated, bounded
                # Nmap phases above. Do not follow them with the expensive NSE
                # vulnerability sweep (ports 1-10000).
                if scanner.name == "nmap" and job.scan_type in (
                    ScanTypeEnum.discovery, ScanTypeEnum.fingerprint
                ):
                    now=datetime.utcnow(); run=ScanEngineRun(scan_id=scan_id,engine="nmap",status="completed",progress=100,findings_count=0,started_at=job.started_at,completed_at=now,metadata_json={"phase":job.scan_type.value})
                    coverage=ScanCoverage(scan_id=scan_id,engine="nmap",target_kind="network" if "/" in job.target else "host",attempted=1,succeeded=1,discovered=discovered_count,status="completed",started_at=job.started_at,completed_at=now)
                    db.add_all([run,coverage]);await db.commit()
                    continue
                run = ScanEngineRun(scan_id=scan_id, engine=scanner.name, status="running", progress=5, started_at=datetime.utcnow())
                try:attempted=max(1,ipaddress.ip_network(job.target,strict=False).num_addresses)
                except ValueError:attempted=1
                coverage=ScanCoverage(scan_id=scan_id,engine=scanner.name,target_kind="network" if "/" in job.target else "host",attempted=attempted,status="running",started_at=datetime.utcnow())
                db.add_all([run,coverage]); job.phase = f"scanning:{scanner.name}"; job.progress = 20 + int(index / max(len(scanners), 1) * 55); await db.commit()
                try:
                    runtime_config = {**policy_config,**dict(job.config or {})}
                    async def update_progress(progress: int, external_id: str):
                        run.progress = max(0, min(progress, 100)); run.external_id = external_id
                        job.progress = min(95, 20 + int((index + progress / 100) / max(len(scanners), 1) * 70))
                        await db.commit(); await db.refresh(job)
                        return job.status != ScanStatusEnum.cancelled
                    runtime_config["_progress_callback"] = update_progress
                    scanner.cancellation_callback=update_progress
                    findings = await scanner.scan(job.target, job.scan_type.value, runtime_config)
                    all_findings.extend(findings)
                    run.status = "completed"; run.progress = 100; run.findings_count = len(findings)
                    coverage.status="completed";coverage.succeeded=attempted;coverage.findings=len(findings)
                    if scanner.artifact_bytes is not None:
                        artifact=persist_artifact(scan_id=scan_id,run_id=run.id,engine=scanner.name,data=scanner.artifact_bytes,extension=scanner.artifact_extension,content_type=scanner.artifact_content_type)
                        db.add(artifact);run.metadata_json={**(run.metadata_json or {}),"artifact_sha256":artifact.sha256,"artifact_size":artifact.size_bytes}
                except ScannerSkipped as skipped:
                    run.status="skipped";run.progress=100;run.error_message=str(skipped)[:2000]
                    coverage.status="skipped";coverage.limitations=[str(skipped)]
                except ScannerCancelled as cancelled:
                    run.status="cancelled";run.progress=100;run.error_message=str(cancelled)
                    coverage.status="cancelled";coverage.limitations=[str(cancelled)]
                    run.completed_at=datetime.utcnow();coverage.completed_at=datetime.utcnow()
                    job.status=ScanStatusEnum.cancelled;job.completed_at=datetime.utcnow();job.phase="cancelled";await db.commit();return
                except Exception as engine_error:
                    logger.exception("Secondary engine %s failed", scanner.name)
                    run.status = "failed"; run.error_message = str(engine_error)[:2000]
                    coverage.status="failed";coverage.limitations=[str(engine_error)[:500]]
                    engine_failures.append(scanner.name)
                finally:
                    run.completed_at = datetime.utcnow();coverage.completed_at=datetime.utcnow();await db.commit()
                await db.refresh(job)
                if job.status == ScanStatusEnum.cancelled:
                    run.status = "cancelled"; run.completed_at = datetime.utcnow(); await db.commit()
                    return

            # 6. Normalize, enrich, calculate risk, store
            for finding in all_findings:
                finding.scan_id = scan_id

                if finding.scanner_engine=="httpx" and finding.evidence:
                    cert_observation=parse_httpx_certificate(finding.evidence)
                    if cert_observation and cert_observation.get("host"):
                        host=cert_observation["host"]
                        web_asset=await db.scalar(select(Asset).where((Asset.ip_address==host)|(Asset.hostname==host)))
                        if web_asset:finding.asset_id=web_asset.id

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
                if finding.asset_id and finding.scanner_engine=="httpx" and finding.evidence:
                    await ingest_httpx_certificate(db,asset_id=finding.asset_id,evidence=finding.evidence,scan_id=scan_id)
                finding.risk_score = calculate_risk(finding, asset_for_risk)

                await ingest_finding(db, finding, scan_id=scan_id, target=job.target)

            await db.commit()

            # 7. Update job status
            job.status = ScanStatusEnum.completed
            job.completed_at = datetime.utcnow()
            job.findings_count = len(all_findings)
            job.progress = 100
            job.phase = "completed"
            job.degraded = bool(engine_failures)
            coverages=(await db.execute(select(ScanCoverage).where(ScanCoverage.scan_id==scan_id))).scalars().all()
            job.coverage_json={"engines_total":len(coverages),"completed":sum(x.status=="completed" for x in coverages),"failed":sum(x.status=="failed" for x in coverages),"skipped":sum(x.status=="skipped" for x in coverages),"attempted":sum(x.attempted for x in coverages),"succeeded":sum(x.succeeded for x in coverages)}
            if engine_failures:
                job.error_message = "Частичный результат: сбой движков " + ", ".join(engine_failures)
            revalidation_id=(job.config or {}).get("revalidation_finding_id")
            if revalidation_id:
                original=await db.get(Finding,uuid.UUID(revalidation_id))
                baseline=int((job.config or {}).get("baseline_occurrence_count",0))
                outcome=evaluate_revalidation(occurrence_count=original.occurrence_count if original else baseline+1,baseline=baseline,coverage_statuses=[x.status for x in coverages],engine_failures=engine_failures)
                if original and outcome=="passed":
                    previous=original.status.value;original.status=FindingStatusEnum.verified;original.verification_status="confirmed";original.updated_at=datetime.utcnow()
                    db.add(FindingHistory(finding_id=original.id,event="revalidation_passed",actor="system",details={"scan_id":str(job.id),"previous_status":previous,"coverage":job.coverage_json}))
                elif original and outcome=="inconclusive":
                    db.add(FindingHistory(finding_id=original.id,event="revalidation_inconclusive",actor="system",details={"scan_id":str(job.id),"failed_engines":engine_failures,"coverage":job.coverage_json}))
            await enqueue_event(db, "scan.degraded" if engine_failures else "scan.completed",
                "high" if engine_failures else "info", {"scan_id": str(job.id), "target": job.target,
                "title": "Сканирование завершено с ошибками" if engine_failures else "Сканирование завершено",
                "findings_count": len(all_findings), "failed_engines": engine_failures})
            await db.commit()

            logger.info(f"Scan {scan_id} completed with {len(all_findings)} findings")

        except ScannerCancelled:
            job.status=ScanStatusEnum.cancelled;job.completed_at=datetime.utcnow();job.phase="cancelled";await db.commit()
        except Exception as e:
            logger.exception(f"Scan {scan_id} failed: {e}")
            job.status = ScanStatusEnum.failed
            job.error_message = str(e)[:2000]
            job.completed_at = datetime.utcnow()
            await enqueue_event(db, "scan.failed", "high", {"scan_id": str(job.id), "target": job.target,
                "title": "Сканирование завершилось ошибкой", "error": str(e)[:500]})
            await db.commit()
