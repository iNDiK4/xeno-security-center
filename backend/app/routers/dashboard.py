from datetime import datetime, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import select, func, case, cast, Float
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.asset import Asset
from app.models.finding import Finding, SeverityEnum
from app.models.scan import ScanJob, ScanStatusEnum

router = APIRouter(prefix="/api/dashboard", tags=["Дашборд"])


@router.get("/summary")
async def dashboard_summary(db: AsyncSession = Depends(get_db)):
    total_assets = (await db.execute(select(func.count(Asset.id)))).scalar() or 0
    total_findings = (await db.execute(select(func.count(Finding.id)))).scalar() or 0

    # Risk distribution by severity
    sev_q = select(Finding.severity, func.count(Finding.id)).group_by(Finding.severity)
    sev_rows = (await db.execute(sev_q)).all()
    risk_dist = {r[0].value if hasattr(r[0], 'value') else str(r[0]): r[1] for r in sev_rows}

    # Average risk
    avg_risk = (await db.execute(select(func.avg(Finding.risk_score)))).scalar()

    # Recent scans
    recent_q = select(ScanJob).order_by(ScanJob.created_at.desc()).limit(5)
    recent_scans = (await db.execute(recent_q)).scalars().all()

    return {
        "total_assets": total_assets,
        "total_findings": total_findings,
        "average_risk_score": round(avg_risk, 2) if avg_risk else 0.0,
        "risk_distribution": risk_dist,
        "recent_scans": [
            {
                "id": str(s.id),
                "target": s.target,
                "scan_type": s.scan_type.value,
                "status": s.status.value,
                "findings_count": s.findings_count,
                "created_at": s.created_at.isoformat(),
            }
            for s in recent_scans
        ],
    }


@router.get("/risk-trend")
async def risk_trend(db: AsyncSession = Depends(get_db)):
    """Daily risk scores for last 30 days."""
    thirty_days_ago = datetime.utcnow() - timedelta(days=30)
    q = select(
        func.date(Finding.created_at).label("day"),
        func.avg(Finding.risk_score).label("avg_risk"),
        func.count(Finding.id).label("count"),
    ).where(Finding.created_at >= thirty_days_ago).group_by(func.date(Finding.created_at)).order_by(func.date(Finding.created_at))

    rows = (await db.execute(q)).all()
    return [
        {"date": str(r[0]), "avg_risk": round(float(r[1]), 2) if r[1] else 0.0, "findings_count": r[2]}
        for r in rows
    ]


@router.get("/top-vulnerable")
async def top_vulnerable(db: AsyncSession = Depends(get_db)):
    """Top 10 most vulnerable assets."""
    q = select(
        Asset.id,
        Asset.hostname,
        Asset.ip_address,
        Asset.criticality,
        func.count(Finding.id).label("finding_count"),
        func.avg(Finding.risk_score).label("avg_risk"),
    ).outerjoin(Finding, Finding.asset_id == Asset.id).group_by(Asset.id).order_by(func.count(Finding.id).desc()).limit(10)

    rows = (await db.execute(q)).all()
    return [
        {
            "id": str(r[0]),
            "hostname": r[1],
            "ip_address": r[2],
            "criticality": r[3].value if hasattr(r[3], 'value') else str(r[3]),
            "finding_count": r[4],
            "avg_risk": round(float(r[5]), 2) if r[5] else 0.0,
        }
        for r in rows
    ]
