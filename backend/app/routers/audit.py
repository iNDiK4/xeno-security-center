from fastapi import APIRouter,Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.audit_log import AuditLog
from app.services.audit_chain import entry_digest
router=APIRouter(prefix="/api/audit",tags=["audit"])
@router.get("/integrity")
async def integrity(db:AsyncSession=Depends(get_db)):
    rows=(await db.scalars(select(AuditLog).where(AuditLog.entry_hash.is_not(None)).order_by(AuditLog.occurred_at,AuditLog.id))).all();previous=None
    for row in rows:
        if row.previous_hash!=previous or row.entry_hash!=entry_digest(previous,row):return {"valid":False,"entries":len(rows),"broken_at":str(row.id)}
        previous=row.entry_hash
    return {"valid":True,"entries":len(rows),"head":previous}
