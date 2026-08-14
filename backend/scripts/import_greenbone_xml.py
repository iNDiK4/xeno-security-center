"""Import an authorized Greenbone XML report into canonical XENO findings."""
import argparse
import asyncio
from datetime import datetime
from pathlib import Path
from sqlalchemy import select
from app.database import AsyncSessionLocal, engine
from app.models.asset import Asset
from app.models.scan import ScanJob, ScanTypeEnum, ScanStatusEnum, ScanEngineRun
from app.scanners.greenbone import GreenboneScanner
from app.services.cve_enrichment import enrich_finding
from app.services.finding_ingestion import ingest_finding
from app.services.risk_engine import calculate_risk


async def run(path: str, report_id: str, target: str):
    raw = Path(path).read_text(encoding="utf-8")
    findings = await GreenboneScanner().parse_output(raw)
    now = datetime.utcnow()
    async with AsyncSessionLocal() as db:
        job = ScanJob(target=target, scan_type=ScanTypeEnum.full, status=ScanStatusEnum.completed,
            started_at=now, completed_at=now, progress=100, phase="imported:greenbone",
            config={"imported_greenbone_report_id": report_id}, findings_count=len(findings))
        db.add(job); await db.flush()
        db.add(ScanEngineRun(scan_id=job.id, engine="greenbone", status="completed", progress=100,
            external_id=report_id, started_at=now, completed_at=now, findings_count=len(findings)))
        asset = (await db.execute(select(Asset).where(Asset.ip_address == target))).scalar_one_or_none()
        for finding in findings:
            finding.asset_id = asset.id if asset else None
            await enrich_finding(finding, db); finding.risk_score = calculate_risk(finding, asset)
            await ingest_finding(db, finding, scan_id=job.id, target=target)
        await db.commit()
        print(f"scan_id={job.id} findings={len(findings)}")
    await engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", required=True); parser.add_argument("--report-id", required=True); parser.add_argument("--target", required=True)
    args = parser.parse_args(); asyncio.run(run(args.file, args.report_id, args.target))
