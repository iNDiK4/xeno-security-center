from starlette.middleware.base import BaseHTTPMiddleware
from app.database import AsyncSessionLocal
from app.models.audit_log import AuditLog
class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self,request,call_next):
        response=await call_next(request)
        if request.url.path.startswith("/api/") and request.method in {"POST","PUT","PATCH","DELETE"}:
            try:
                async with AsyncSessionLocal() as db:
                    actor=getattr(getattr(request,"state",None),"user",None)
                    db.add(AuditLog(actor=getattr(actor,"username","anonymous"),action=request.method,resource=request.url.path,source_ip=request.headers.get("x-real-ip") or (request.client.host if request.client else None),status_code=response.status_code,details={"query":str(request.url.query)[:1000]}));await db.commit()
            except Exception:pass
        return response
