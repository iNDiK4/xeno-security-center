import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.finding import Finding, SeverityEnum, FindingStatusEnum, FindingHistory, FindingComment
from app.models.asset import Asset, ExposureChange
from app.models.scan import ScanJob, ScanPolicy, ScanTypeEnum
from app.services.remediation import can_transition, TERMINAL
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

class CommentCreate(BaseModel):
    body: str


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


@router.get("/workflow/summary")
async def workflow_summary(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(Finding.status, func.count(Finding.id)).group_by(Finding.status))).all()
    active = Finding.status.notin_(list(TERMINAL))
    overdue = await db.scalar(select(func.count(Finding.id)).where(Finding.due_at < datetime.utcnow(), active)) or 0
    unassigned = await db.scalar(select(func.count(Finding.id)).where(Finding.assignee.is_(None), active)) or 0
    return {"by_status": {getattr(s, "value", str(s)): count for s, count in rows}, "overdue": overdue, "unassigned": unassigned}


@router.get("/{finding_id}", response_model=FindingResponse)
async def get_finding(finding_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    finding = (await db.execute(select(Finding).where(Finding.id == finding_id))).scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Находка не найдена")
    return finding

@router.patch("/{finding_id}", response_model=FindingResponse)
async def update_finding(finding_id: uuid.UUID, body: FindingUpdate, request: Request, db: AsyncSession = Depends(get_db)):
    finding = (await db.execute(select(Finding).where(Finding.id == finding_id))).scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Находка не найдена")
    if body.status == FindingStatusEnum.accepted:
        raise HTTPException(status_code=409, detail="Принятие риска выполняется только через согласованный запрос исключения")
    if body.status and not can_transition(finding.status.value, body.status.value):
        raise HTTPException(status_code=409, detail=f"Недопустимый переход {finding.status.value} → {body.status.value}")
    actor = request.state.user.username
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(finding, field, value)
    if body.status in {FindingStatusEnum.resolved, FindingStatusEnum.fixed} and not body.resolution_note:
        raise HTTPException(status_code=422, detail="Для устранения требуется комментарий о выполненных работах")
    if body.status in {FindingStatusEnum.resolved,FindingStatusEnum.fixed} and finding.asset_id:
        db.add(ExposureChange(asset_id=finding.asset_id,change_type="vulnerability_fixed",severity="info",field="finding",old_value=finding.title,new_value=body.status.value,source="operator",details={"finding_id":str(finding.id),"actor":actor}))
    finding.updated_at = datetime.utcnow()
    db.add(FindingHistory(finding_id=finding.id, event="updated", actor=actor,
        details=body.model_dump(mode="json", exclude_unset=True)))
    await db.commit(); await db.refresh(finding)
    return finding


@router.get("/{finding_id}/history")
async def finding_history(finding_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    history = (await db.scalars(select(FindingHistory).where(FindingHistory.finding_id == finding_id).order_by(FindingHistory.occurred_at.desc()))).all()
    comments = (await db.scalars(select(FindingComment).where(FindingComment.finding_id == finding_id).order_by(FindingComment.created_at.desc()))).all()
    return {"events": [{"event": h.event, "actor": h.actor, "details": h.details, "at": h.occurred_at} for h in history], "comments": [{"id": str(c.id), "author": c.author, "body": c.body, "at": c.created_at} for c in comments]}


@router.post("/{finding_id}/comments")
async def add_comment(finding_id: uuid.UUID, payload: CommentCreate, request: Request, db: AsyncSession = Depends(get_db)):
    if not payload.body.strip() or len(payload.body) > 4000:
        raise HTTPException(422, "Комментарий должен содержать от 1 до 4000 символов")
    if not await db.get(Finding, finding_id):
        raise HTTPException(404, "Находка не найдена")
    comment = FindingComment(finding_id=finding_id, author=request.state.user.username, body=payload.body.strip())
    db.add(comment)
    db.add(FindingHistory(finding_id=finding_id, event="commented", actor=request.state.user.username))
    await db.commit(); await db.refresh(comment)
    return {"id": str(comment.id), "author": comment.author, "body": comment.body, "at": comment.created_at}

@router.post("/{finding_id}/revalidate",status_code=202)
async def revalidate_finding(finding_id:uuid.UUID,request:Request,db:AsyncSession=Depends(get_db)):
    finding=await db.get(Finding,finding_id)
    if not finding: raise HTTPException(404,"Находка не найдена")
    if finding.status not in {FindingStatusEnum.resolved,FindingStatusEnum.fixed}:
        raise HTTPException(409,"Повторная проверка доступна после фиксации выполненного исправления")
    if not finding.asset_id: raise HTTPException(409,"Для находки не определён актив")
    asset=await db.get(Asset,finding.asset_id)
    if not asset or not asset.ip_address: raise HTTPException(409,"У актива нет проверяемого адреса")
    active=await db.scalar(select(ScanJob.id).where(ScanJob.status.in_(["pending","running"]),ScanJob.config["revalidation_finding_id"].astext==str(finding.id)))
    if active: raise HTTPException(409,"Повторная проверка уже выполняется")
    policy=await db.scalar(select(ScanPolicy).where(ScanPolicy.slug=="host-deep",ScanPolicy.enabled.is_(True)))
    job=ScanJob(target=asset.ip_address,scan_type=ScanTypeEnum.host_scan,policy_id=policy.id if policy else None,
        config={"revalidation_finding_id":str(finding.id),"baseline_occurrence_count":finding.occurrence_count,
                "requested_by":request.state.user.username,"purpose":"finding_revalidation"})
    db.add(job);await db.flush();db.add(FindingHistory(finding_id=finding.id,event="revalidation_started",actor=request.state.user.username,details={"scan_id":str(job.id),"target":asset.ip_address}));await db.commit()
    from app.services.scan_dispatch import dispatch_scan_job
    await dispatch_scan_job(db,job)
    return {"scan_id":str(job.id),"finding_id":str(finding.id),"status":"pending","target":asset.ip_address}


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
