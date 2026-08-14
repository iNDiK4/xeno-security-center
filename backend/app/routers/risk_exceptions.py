import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.finding import Finding, FindingHistory, FindingStatusEnum
from app.models.risk_exception import RiskExceptionRequest
from app.services.risk_exceptions import expire_due_risk_exceptions

router = APIRouter(prefix="/api/risk-exceptions", tags=["risk-exceptions"])


class ExceptionCreate(BaseModel):
    finding_id: uuid.UUID
    reason: str = Field(min_length=20, max_length=5000)
    expires_at: datetime


class ExceptionReview(BaseModel):
    decision: str = Field(pattern="^(approved|rejected)$")
    note: str = Field(min_length=3, max_length=5000)


def view(row: RiskExceptionRequest, finding: Finding | None = None):
    return {"id": row.id, "finding_id": row.finding_id, "finding_title": finding.title if finding else None,
            "status": row.status, "requester": row.requester, "reason": row.reason,
            "expires_at": row.expires_at, "reviewer": row.reviewer, "review_note": row.review_note,
            "requested_at": row.requested_at, "reviewed_at": row.reviewed_at}


@router.get("")
async def list_requests(status: str | None = Query(None, pattern="^(pending|approved|rejected|cancelled|expired)$"),
                        db: AsyncSession = Depends(get_db)):
    if await expire_due_risk_exceptions(db): await db.commit()
    query = select(RiskExceptionRequest, Finding).join(Finding).order_by(RiskExceptionRequest.requested_at.desc())
    if status: query = query.where(RiskExceptionRequest.status == status)
    return [view(row, finding) for row, finding in (await db.execute(query)).all()]


@router.post("", status_code=201)
async def create_request(body: ExceptionCreate, request: Request, db: AsyncSession = Depends(get_db)):
    finding = await db.get(Finding, body.finding_id)
    if not finding: raise HTTPException(404, "Находка не найдена")
    now = datetime.utcnow()
    if body.expires_at <= now or body.expires_at > now + timedelta(days=365):
        raise HTTPException(422, "Срок исключения должен быть в будущем и не превышать один год")
    active = await db.scalar(select(RiskExceptionRequest.id).where(
        RiskExceptionRequest.finding_id == body.finding_id,
        RiskExceptionRequest.status.in_(("pending", "approved")),
    ))
    if active: raise HTTPException(409, "Для находки уже существует активный запрос")
    row = RiskExceptionRequest(finding_id=finding.id, requester=request.state.user.username,
                               reason=body.reason.strip(), expires_at=body.expires_at)
    db.add(row); await db.flush()
    db.add(FindingHistory(finding_id=finding.id, event="risk_exception_requested",
                          actor=request.state.user.username, details={"request_id": str(row.id), "expires_at": body.expires_at.isoformat()}))
    await db.commit(); await db.refresh(row)
    return view(row, finding)


@router.post("/{request_id}/review")
async def review_request(request_id: uuid.UUID, body: ExceptionReview, request: Request,
                         db: AsyncSession = Depends(get_db)):
    if request.state.user.role != "admin": raise HTTPException(403, "Требуется администратор")
    row = await db.get(RiskExceptionRequest, request_id)
    if not row: raise HTTPException(404, "Запрос не найден")
    if row.status != "pending": raise HTTPException(409, "Запрос уже рассмотрен")
    if body.decision == "approved" and row.expires_at <= datetime.utcnow():
        raise HTTPException(409, "Запрошенный срок уже истёк")
    finding = await db.get(Finding, row.finding_id)
    if not finding: raise HTTPException(409, "Связанная находка удалена")
    row.status = body.decision; row.reviewer = request.state.user.username
    row.review_note = body.note.strip(); row.reviewed_at = datetime.utcnow()
    if body.decision == "approved":
        finding.status = FindingStatusEnum.accepted
        finding.accepted_until = row.expires_at; finding.accepted_reason = row.reason; finding.accepted_by = row.reviewer
    db.add(FindingHistory(finding_id=finding.id, event=f"risk_exception_{body.decision}", actor=row.reviewer,
                          details={"request_id": str(row.id), "note": row.review_note, "expires_at": row.expires_at.isoformat()}))
    await db.commit()
    return view(row, finding)


@router.post("/{request_id}/cancel")
async def cancel_request(request_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)):
    row = await db.get(RiskExceptionRequest, request_id)
    if not row: raise HTTPException(404, "Запрос не найден")
    if row.status != "pending": raise HTTPException(409, "Можно отменить только ожидающий запрос")
    if request.state.user.role != "admin" and row.requester != request.state.user.username:
        raise HTTPException(403, "Можно отменить только собственный запрос")
    row.status = "cancelled"; row.reviewed_at = datetime.utcnow(); row.reviewer = request.state.user.username
    await db.commit(); return view(row)

