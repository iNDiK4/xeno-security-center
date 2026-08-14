import hashlib
import secrets
from datetime import datetime, timedelta

from passlib.context import CryptContext
from sqlalchemy import select

from app.config import settings
from app.database import AsyncSessionLocal
from app.models.user import User, UserSession

passwords = CryptContext(schemes=["bcrypt"], deprecated="auto")


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(48)


async def bootstrap_admin() -> None:
    username = settings.BOOTSTRAP_ADMIN_USERNAME.strip()
    password = settings.BOOTSTRAP_ADMIN_PASSWORD
    if not username or not password:
        return
    async with AsyncSessionLocal() as db:
        exists = await db.scalar(select(User.id).limit(1))
        if exists:
            return
        db.add(User(username=username, password_hash=passwords.hash(password), role="admin"))
        await db.commit()


async def create_session(user: User, source_ip: str | None, user_agent: str | None):
    token, csrf = new_token(), new_token()
    session = UserSession(
        user_id=user.id,
        token_hash=digest(token),
        csrf_hash=digest(csrf),
        source_ip=source_ip,
        user_agent=(user_agent or "")[:500],
        expires_at=datetime.utcnow() + timedelta(hours=settings.SESSION_TTL_HOURS),
    )
    return session, token, csrf
