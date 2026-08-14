from datetime import datetime

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.models.user import User, UserSession
from app.security import create_session, digest, passwords

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=8, max_length=256)
    otp: str | None = Field(default=None, pattern=r"^\d{6}$")


def public_user(user: User):
    return {"id": str(user.id), "username": user.username, "role": user.role, "mfa_enabled": user.mfa_enabled}


@router.post("/login")
async def login(payload: LoginRequest, request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    user = await db.scalar(select(User).where(User.username == payload.username))
    if not user or not user.is_active or not passwords.verify(payload.password, user.password_hash):
        raise HTTPException(401, "Неверный логин или пароль")
    if user.mfa_enabled and (not payload.otp or not pyotp.TOTP(user.mfa_secret).verify(payload.otp, valid_window=1)):
        raise HTTPException(401, "Требуется корректный код MFA")
    session, token, csrf = await create_session(user, request.client.host if request.client else None, request.headers.get("user-agent"))
    user.last_login_at = datetime.utcnow()
    db.add(session)
    await db.commit()
    response.set_cookie("xeno_session", token, httponly=True, secure=settings.SESSION_COOKIE_SECURE, samesite="strict", max_age=settings.SESSION_TTL_HOURS * 3600, path="/")
    response.set_cookie("xeno_csrf", csrf, httponly=False, secure=settings.SESSION_COOKIE_SECURE, samesite="strict", max_age=settings.SESSION_TTL_HOURS * 3600, path="/")
    return {"user": public_user(user), "csrf_token": csrf}


@router.get("/me")
async def me(request: Request):
    return {"user": public_user(request.state.user)}


@router.post("/logout")
async def logout(request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    session = await db.get(UserSession, request.state.session_id)
    if session:
        session.revoked_at = datetime.utcnow()
        await db.commit()
    response.delete_cookie("xeno_session", path="/")
    response.delete_cookie("xeno_csrf", path="/")
    return {"ok": True}
