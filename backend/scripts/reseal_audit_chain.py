"""One-time controlled baseline for audit rows created before hash chaining."""
import asyncio
from sqlalchemy import select,text
from app.database import AsyncSessionLocal
from app.models.audit_log import AuditLog
from app.services.audit_chain import entry_digest
async def main():
    async with AsyncSessionLocal() as db:
        await db.execute(text("SELECT pg_advisory_xact_lock(1480861)"))
        rows=(await db.scalars(select(AuditLog).order_by(AuditLog.occurred_at,AuditLog.id))).all();previous=None
        for row in rows:
            row.previous_hash=previous;row.entry_hash=entry_digest(previous,row);previous=row.entry_hash
        await db.commit();print(f"resealed={len(rows)} head={previous}")
if __name__=="__main__":asyncio.run(main())
