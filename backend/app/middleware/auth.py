import hmac
from datetime import datetime

from fastapi.responses import JSONResponse
from sqlalchemy import select
from starlette.middleware.base import BaseHTTPMiddleware

from app.database import AsyncSessionLocal
from app.models.user import User, UserSession
from app.security import digest

PUBLIC_PATHS = {"/api/health", "/api/auth/login"}
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}
ADMIN_PREFIXES = ("/api/users", "/api/credentials", "/api/external-scopes", "/api/ai/configure", "/api/intelligence/bdu")


class AuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        path = request.url.path
        if not path.startswith("/api/") or path in PUBLIC_PATHS:
            return await call_next(request)
        raw = request.cookies.get("xeno_session")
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
            if request.method in UNSAFE:
                csrf = request.headers.get("x-csrf-token", "")
                if not csrf or not hmac.compare_digest(digest(csrf), session.csrf_hash):
                    return JSONResponse({"detail": "CSRF-проверка не пройдена"}, status_code=403)
                if user.role == "viewer":
                    return JSONResponse({"detail": "Недостаточно прав: требуется оператор"}, status_code=403)
                self_mfa = path.startswith("/api/users/me/mfa/")
                if user.role != "admin" and path.startswith(ADMIN_PREFIXES) and not self_mfa:
                    return JSONResponse({"detail": "Недостаточно прав: требуется администратор"}, status_code=403)
        return await call_next(request)
