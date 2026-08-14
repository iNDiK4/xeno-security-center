from datetime import datetime
import uuid
from sqlalchemy import select,text
from starlette.middleware.base import BaseHTTPMiddleware
from app.database import AsyncSessionLocal
from app.models.audit_log import AuditLog
from app.services.audit_chain import entry_digest
class AuditMiddleware(BaseHTTPMiddleware):
 async def dispatch(self,request,call_next):
  response=await call_next(request)
  if request.url.path.startswith("/api/") and request.method in {"POST","PUT","PATCH","DELETE"}:
   try:
    async with AsyncSessionLocal() as db:
     await db.execute(text("SELECT pg_advisory_xact_lock(1480861)"))
     previous=await db.scalar(select(AuditLog.entry_hash).where(AuditLog.entry_hash.is_not(None)).order_by(AuditLog.occurred_at.desc(),AuditLog.id.desc()).limit(1))
     user=getattr(getattr(request,"state",None),"user",None);now=datetime.utcnow()
     log=AuditLog(id=uuid.uuid4(),actor=getattr(user,"username","anonymous"),action=request.method,resource=request.url.path,source_ip=request.headers.get("x-real-ip") or (request.client.host if request.client else None),status_code=response.status_code,details={"query":str(request.url.query)[:1000],"auth_type":getattr(getattr(request,"state",None),"auth_type",None),"request_id":getattr(request.state,"request_id",None)},occurred_at=now,previous_hash=previous)
     log.entry_hash=entry_digest(previous,log);db.add(log);await db.commit()
   except Exception: pass
  return response
