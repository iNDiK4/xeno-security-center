from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.finding import Finding, FindingHistory, FindingStatusEnum
from app.models.risk_exception import RiskExceptionRequest


async def expire_due_risk_exceptions(db: AsyncSession, now: datetime | None = None) -> int:
    now = now or datetime.utcnow()
    rows = (await db.scalars(select(RiskExceptionRequest).where(
        RiskExceptionRequest.status == "approved",
        RiskExceptionRequest.expires_at <= now,
    ).with_for_update(skip_locked=True))).all()
    for row in rows:
        row.status = "expired"; row.reviewed_at = now
        finding = await db.get(Finding, row.finding_id)
        if finding and finding.status == FindingStatusEnum.accepted:
            finding.status = FindingStatusEnum.confirmed
            finding.accepted_until = None; finding.accepted_reason = None; finding.accepted_by = None
            db.add(FindingHistory(finding_id=finding.id, event="risk_exception_expired", actor="system",
                                  details={"request_id": str(row.id)}))
    return len(rows)

