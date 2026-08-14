from datetime import datetime, timedelta
from fastapi import APIRouter, Depends
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.asset import Asset
from app.models.finding import Finding, SeverityEnum
from app.models.scan import ScanJob, ScanStatusEnum

router = APIRouter(prefix="/api/posture", tags=["Состояние защиты"])


@router.get("/overview")
async def overview(db: AsyncSession = Depends(get_db)):
    assets = (await db.execute(select(func.count(Asset.id)))).scalar() or 0
    findings = (await db.execute(select(Finding))).scalars().all()
    active = [f for f in findings if f.severity != SeverityEnum.info]
    critical = sum(1 for f in active if f.severity == SeverityEnum.critical)
    high = sum(1 for f in active if f.severity == SeverityEnum.high)
    kev = sum(1 for f in active if f.kev_active)
    weighted = sum({"critical": 10, "high": 7, "medium": 4, "low": 1}.get(f.severity.value, 0) for f in active)
    exposure = min(100, round((weighted / max(assets, 1)) * 2.2))
    secure_score = max(0, 100 - exposure)
    last_scan = (await db.execute(select(ScanJob).where(ScanJob.status == ScanStatusEnum.completed).order_by(ScanJob.completed_at.desc()).limit(1))).scalar_one_or_none()
    return {
        "exposure_score": exposure,
        "secure_score": secure_score,
        "assets": assets,
        "active_findings": len(active),
        "critical": critical,
        "high": high,
        "kev": kev,
        "last_scan_at": last_scan.completed_at.isoformat() if last_scan and last_scan.completed_at else None,
        "coverage": 100 if assets else 0,
    }


@router.get("/recommendations")
async def recommendations(db: AsyncSession = Depends(get_db)):
    findings = (await db.execute(select(Finding).order_by(Finding.risk_score.desc().nullslast(), Finding.created_at.desc()))).scalars().all()
    grouped = {}
    for f in findings:
        key = (f.cve_ids or [f.title])[0]
        item = grouped.setdefault(key, {
            "id": str(f.id), "key": key, "title": f.title, "severity": f.severity.value,
            "risk_score": f.risk_score or 0, "epss_score": f.epss_score, "kev_active": f.kev_active,
            "affected_assets": set(), "remediation": f.remediation or "Проверьте затронутый сервис, установите обновление и повторите сканирование.",
        })
        if f.asset_id: item["affected_assets"].add(str(f.asset_id))
        item["risk_score"] = max(item["risk_score"], f.risk_score or 0)
        item["kev_active"] = item["kev_active"] or f.kev_active
    result = []
    for item in grouped.values():
        item["affected_assets"] = len(item["affected_assets"])
        item["impact"] = min(25, round(item["risk_score"] * max(item["affected_assets"], 1) * 1.5, 1))
        item["priority"] = "немедленно" if item["kev_active"] or item["severity"] == "critical" else "высокий" if item["severity"] == "high" else "плановый"
        result.append(item)
    return sorted(result, key=lambda x: (x["kev_active"], x["risk_score"], x["affected_assets"]), reverse=True)[:50]


@router.get("/events")
async def events(db: AsyncSession = Depends(get_db)):
    scans = (await db.execute(select(ScanJob).order_by(ScanJob.created_at.desc()).limit(30))).scalars().all()
    findings = (await db.execute(select(Finding).order_by(Finding.created_at.desc()).limit(30))).scalars().all()
    items = []
    for s in scans:
        items.append({"id": str(s.id), "at": s.created_at.isoformat(), "type": "scan", "severity": "high" if s.status == ScanStatusEnum.failed else "info", "title": f"Сканирование {s.target}", "detail": f"Профиль: {s.scan_type.value} · Статус: {s.status.value} · Находок: {s.findings_count}"})
    for f in findings:
        items.append({"id": str(f.id), "at": f.created_at.isoformat(), "type": "finding", "severity": f.severity.value, "title": f.title, "detail": f"Источник: {f.scanner_engine} · Риск: {round(f.risk_score or 0, 1)}"})
    return sorted(items, key=lambda x: x["at"], reverse=True)[:50]
