import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.finding import Finding, SeverityEnum, FindingStatusEnum, FindingHistory
from pydantic import BaseModel
from app.schemas.finding import (
    FindingResponse,
    FindingListResponse,
    AIExplanationResponse,
)

router = APIRouter(prefix="/api/findings", tags=["Уязвимости"])

class FindingUpdate(BaseModel):
    status: FindingStatusEnum | None = None
    assignee: str | None = None
    due_at: datetime | None = None
    resolution_note: str | None = None
    accepted_until: datetime | None = None
    accepted_reason: str | None = None
    accepted_by: str | None = None


@router.get("", response_model=FindingListResponse)
async def list_findings(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    scan_id: uuid.UUID | None = None,
    severity: SeverityEnum | None = None,
    asset_id: uuid.UUID | None = None,
    scanner_engine: str | None = None,
    status: FindingStatusEnum | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(Finding).order_by(Finding.created_at.desc())
    count_q = select(func.count(Finding.id))

    if scan_id:
        query = query.where(Finding.scan_id == scan_id)
        count_q = count_q.where(Finding.scan_id == scan_id)
    if severity:
        query = query.where(Finding.severity == severity)
        count_q = count_q.where(Finding.severity == severity)
    if asset_id:
        query = query.where(Finding.asset_id == asset_id)
        count_q = count_q.where(Finding.asset_id == asset_id)
    if scanner_engine:
        query = query.where(Finding.scanner_engine == scanner_engine)
        count_q = count_q.where(Finding.scanner_engine == scanner_engine)
    if status:
        query = query.where(Finding.status == status)
        count_q = count_q.where(Finding.status == status)

    total = (await db.execute(count_q)).scalar() or 0
    items = (await db.execute(query.offset((page - 1) * page_size).limit(page_size))).scalars().all()

    return FindingListResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/{finding_id}", response_model=FindingResponse)
async def get_finding(finding_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    finding = (await db.execute(select(Finding).where(Finding.id == finding_id))).scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Находка не найдена")
    return finding

@router.patch("/{finding_id}", response_model=FindingResponse)
async def update_finding(finding_id: uuid.UUID, body: FindingUpdate, db: AsyncSession = Depends(get_db)):
    finding = (await db.execute(select(Finding).where(Finding.id == finding_id))).scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Находка не найдена")
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(finding, field, value)
    if body.status == FindingStatusEnum.accepted and not (body.accepted_reason and body.accepted_by and body.accepted_until):
        raise HTTPException(status_code=422, detail="Для принятия риска обязательны причина, оператор и срок действия")
    finding.updated_at = datetime.utcnow()
    db.add(FindingHistory(finding_id=finding.id, event="updated", actor=body.accepted_by or "operator",
        details=body.model_dump(mode="json", exclude_unset=True)))
    await db.commit(); await db.refresh(finding)
    return finding


@router.post("/{finding_id}/explain", response_model=AIExplanationResponse)
async def explain_finding(finding_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    from app.services.ai_explainer import explain_finding as _explain
    from app.config import settings as cfg

    finding = (await db.execute(select(Finding).where(Finding.id == finding_id))).scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Находка не найдена")

    explanation = await _explain(finding, cfg)
    finding.ai_explanation = explanation
    finding.ai_explanation_at = datetime.utcnow()
    await db.commit()
    await db.refresh(finding)

    return AIExplanationResponse(
        finding_id=finding.id,
        explanation=explanation,
        generated_at=finding.ai_explanation_at,
    )


@router.post("/explain-batch")
async def explain_batch(finding_ids: list[uuid.UUID], db: AsyncSession = Depends(get_db)):
    from app.services.ai_explainer import explain_finding as _explain
    from app.config import settings as cfg

    results = []
    for fid in finding_ids:
        finding = (await db.execute(select(Finding).where(Finding.id == fid))).scalar_one_or_none()
        if not finding:
            continue
        explanation = await _explain(finding, cfg)
        finding.ai_explanation = explanation
        finding.ai_explanation_at = datetime.utcnow()
        results.append(AIExplanationResponse(
            finding_id=finding.id, explanation=explanation, generated_at=finding.ai_explanation_at
        ))
    await db.commit()
    return {"explained": len(results), "results": results}


@router.get("/stats/summary")
async def findings_stats(db: AsyncSession = Depends(get_db)):
    """Severity distribution and top CVEs."""
    sev_q = select(Finding.severity, func.count(Finding.id)).group_by(Finding.severity)
    sev_rows = (await db.execute(sev_q)).all()
    severity_dist = {str(row[0]): row[1] for row in sev_rows}

    # Top CVEs
    cve_q = """
        SELECT unnest(cve_ids) AS cve, COUNT(*) AS cnt
        FROM findings
        WHERE cve_ids IS NOT NULL
        GROUP BY cve
        ORDER BY cnt DESC
        LIMIT 10
    """
    cve_rows = (await db.execute(cve_q)).fetchall()
    top_cves = [{"cve_id": r[0], "count": r[1]} for r in cve_rows]

    return {"severity_distribution": severity_dist, "top_cves": top_cves}
