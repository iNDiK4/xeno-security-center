import asyncio
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.models.asset import Asset
from app.models.scan import ScanJob, ScanTypeEnum, ScanStatusEnum, ScanEngineRun
from app.scanners.greenbone import GreenboneScanner
from app.services.cve_enrichment import enrich_finding
from app.services.finding_ingestion import ingest_finding
from app.services.risk_engine import calculate_risk

router = APIRouter(prefix="/api/greenbone", tags=["Greenbone"])


class ImportReport(BaseModel):
    report_id: str
    target: str


@router.get("/status")
async def status():
    if not settings.GREENBONE_ENABLED:
        return {"enabled": False, "connected": False}
    try:
        version = await asyncio.to_thread(GreenboneScanner().version)
        return {"enabled": True, "connected": True, "version": version}
    except Exception as exc:
        return {"enabled": True, "connected": False, "error": str(exc)[:300]}


@router.post("/reports/import")
async def import_report(body: ImportReport, db: AsyncSession = Depends(get_db)):
    if not settings.GREENBONE_ENABLED:
        raise HTTPException(503, "Greenbone integration is disabled")
    scanner = GreenboneScanner()
    try:
        raw = await asyncio.to_thread(scanner._report, body.report_id)
        findings = await scanner.parse_output(raw)
    except Exception as exc:
        raise HTTPException(502, f"Не удалось получить отчёт Greenbone: {str(exc)[:300]}")

    now = datetime.utcnow()
    job = ScanJob(target=body.target, scan_type=ScanTypeEnum.full, status=ScanStatusEnum.completed,
        started_at=now, completed_at=now, progress=100, phase="imported:greenbone",
        config={"imported_greenbone_report_id": body.report_id}, findings_count=len(findings))
    db.add(job); await db.flush()
    db.add(ScanEngineRun(scan_id=job.id, engine="greenbone", status="completed", progress=100,
        external_id=body.report_id, started_at=now, completed_at=now, findings_count=len(findings)))
    asset = (await db.execute(select(Asset).where(Asset.ip_address == body.target))).scalar_one_or_none()
    for finding in findings:
        finding.asset_id = asset.id if asset else None
        await enrich_finding(finding, db)
        finding.risk_score = calculate_risk(finding, asset)
        await ingest_finding(db, finding, scan_id=job.id, target=body.target)
    await db.commit()
    return {"scan_id": str(job.id), "report_id": body.report_id, "findings_received": len(findings)}
