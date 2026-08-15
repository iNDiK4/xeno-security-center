import hmac
from datetime import datetime

from fastapi.responses import JSONResponse
from sqlalchemy import select
from starlette.middleware.base import BaseHTTPMiddleware

from app.database import AsyncSessionLocal
from app.models.user import User, UserSession, ApiToken
from app.security import digest

PUBLIC_PATHS = {"/api/health", "/api/auth/login", "/api/setup/status", "/api/setup/initialize"}
PUBLIC_PREFIXES = ("/api/collector/",)
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}
ADMIN_PREFIXES = ("/api/users", "/api/credentials", "/api/external-scopes", "/api/ai/configure", "/api/intelligence/bdu", "/api/notifications", "/api/collectors")
SELF_SERVICE_PREFIXES = ("/api/auth/logout", "/api/users/me/mfa/", "/api/tokens")

def session_permission_error(role: str, method: str, path: str):
    if method not in UNSAFE:return None
    self_service=path.startswith(SELF_SERVICE_PREFIXES)
    if role=="viewer" and not self_service:return 403,"Недостаточно прав: требуется оператор"
    if role!="admin" and path.startswith(ADMIN_PREFIXES) and not self_service:return 403,"Недостаточно прав: требуется администратор"
    return None


class AuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        path = request.url.path
        if not path.startswith("/api/") or path in PUBLIC_PATHS or path.startswith(PUBLIC_PREFIXES):
            return await call_next(request)
        bearer = request.headers.get("authorization", "")
        token_raw = bearer[7:].strip() if bearer.lower().startswith("bearer ") else ""
        raw = request.cookies.get("xeno_session")
        if token_raw:
            async with AsyncSessionLocal() as db:
                row = (await db.execute(select(ApiToken, User).join(User, User.id == ApiToken.user_id).where(
                    ApiToken.token_hash == digest(token_raw), ApiToken.revoked_at.is_(None), User.is_active.is_(True)
                ))).first()
                if not row or (row[0].expires_at and row[0].expires_at <= datetime.utcnow()):
                    return JSONResponse({"detail": "API token недействителен"}, status_code=401)
                token, user = row; scopes=set(token.scopes or [])
                if "read" not in scopes and "admin" not in scopes:
                    return JSONResponse({"detail": "API token не имеет scope read"}, status_code=403)
                if request.method in UNSAFE:
                    needed = "scan:write" if path.startswith("/api/scans") else "findings:write" if path.startswith("/api/findings") else "admin"
                    if needed not in scopes and "admin" not in scopes:
                        return JSONResponse({"detail": f"API token не имеет scope {needed}"}, status_code=403)
                token.last_used_at=datetime.utcnow(); await db.commit()
                request.state.user=user; request.state.api_token_id=token.id; request.state.auth_type="api_token"
            return await call_next(request)
        if not raw:
            return JSONResponse({"detail": "Требуется вход"}, status_code=401)
        async with AsyncSessionLocal() as db:
            row = (await db.execute(
                select(UserSession, User).join(User, User.id == UserSession.user_id).where(
                    UserSession.token_hash == digest(raw), UserSession.revoked_at.is_(None),
                    UserSession.expires_at > datetime.utcnow(), User.is_active.is_(True)
                )
            )).first()
            if not row:
                return JSONResponse({"detail": "Сессия недействительна"}, status_code=401)
            session, user = row
            request.state.user = user
            request.state.session_id = session.id
            request.state.auth_type = "session"
            if request.method in UNSAFE:
                csrf = request.headers.get("x-csrf-token", "")
                if not csrf or not hmac.compare_digest(digest(csrf), session.csrf_hash):
                    return JSONResponse({"detail": "CSRF-проверка не пройдена"}, status_code=403)
                denied=session_permission_error(user.role,request.method,path)
                if denied:return JSONResponse({"detail":denied[1]},status_code=denied[0])
        return await call_next(request)
