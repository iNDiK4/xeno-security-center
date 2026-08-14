from datetime import datetime, timedelta
import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from app.config import settings
from app.database import get_db
from app.models.user import LoginAttempt, User, UserSession
from app.security import create_session, digest, passwords
from app.services.secret_store import decrypt_mfa_secret,encrypt_secret

router=APIRouter(prefix="/api/auth",tags=["auth"])
DUMMY_PASSWORD_HASH=passwords.hash("xeno-dummy-password-for-timing")
class LoginRequest(BaseModel):
    username:str=Field(min_length=1,max_length=100); password:str=Field(min_length=8,max_length=256); otp:str|None=Field(default=None,pattern=r"^\d{6}$")
def public_user(user:User): return {"id":str(user.id),"username":user.username,"role":user.role,"mfa_enabled":user.mfa_enabled}

@router.post("/login")
async def login(payload:LoginRequest,request:Request,response:Response,db:AsyncSession=Depends(get_db)):
    source_ip=request.headers.get("x-real-ip") or (request.client.host if request.client else "unknown")
    identity_hash=digest(payload.username.strip().lower()); cutoff=datetime.utcnow()-timedelta(minutes=15)
    last_success=await db.scalar(select(func.max(LoginAttempt.occurred_at)).where(LoginAttempt.identity_hash==identity_hash,LoginAttempt.source_ip==source_ip,LoginAttempt.successful.is_(True)))
    since=max(cutoff,last_success) if last_success else cutoff
    failures=await db.scalar(select(func.count(LoginAttempt.id)).where(LoginAttempt.identity_hash==identity_hash,LoginAttempt.source_ip==source_ip,LoginAttempt.successful.is_(False),LoginAttempt.occurred_at>=since)) or 0
    if failures>=5: raise HTTPException(429,"Слишком много неудачных попыток. Повторите вход через 15 минут",headers={"Retry-After":"900"})
    user=await db.scalar(select(User).where(User.username==payload.username)); valid=passwords.verify(payload.password,user.password_hash if user else DUMMY_PASSWORD_HASH)
    if not user or not user.is_active or not valid:
        db.add(LoginAttempt(identity_hash=identity_hash,source_ip=source_ip,successful=False));await db.commit();raise HTTPException(401,"Неверный логин или пароль")
    mfa_secret=decrypt_mfa_secret(user.mfa_secret) if user.mfa_secret else None
    if mfa_secret and user.mfa_secret==mfa_secret:user.mfa_secret=encrypt_secret(mfa_secret)
    if user.mfa_enabled and (not payload.otp or not pyotp.TOTP(mfa_secret).verify(payload.otp,valid_window=1)):
        db.add(LoginAttempt(identity_hash=identity_hash,source_ip=source_ip,successful=False));await db.commit();raise HTTPException(401,"Требуется корректный код MFA")
    session,token,csrf=await create_session(user,source_ip,request.headers.get("user-agent"));user.last_login_at=datetime.utcnow()
    db.add(session);db.add(LoginAttempt(identity_hash=identity_hash,source_ip=source_ip,successful=True));await db.commit()
    response.set_cookie("xeno_session",token,httponly=True,secure=settings.SESSION_COOKIE_SECURE,samesite="strict",max_age=settings.SESSION_TTL_HOURS*3600,path="/")
    response.set_cookie("xeno_csrf",csrf,httponly=False,secure=settings.SESSION_COOKIE_SECURE,samesite="strict",max_age=settings.SESSION_TTL_HOURS*3600,path="/")
    return {"user":public_user(user),"csrf_token":csrf}
@router.get("/me")
async def me(request:Request): return {"user":public_user(request.state.user),"auth_type":request.state.auth_type}
@router.post("/logout")
async def logout(request:Request,response:Response,db:AsyncSession=Depends(get_db)):
    session=await db.get(UserSession,request.state.session_id)
    if session: session.revoked_at=datetime.utcnow();await db.commit()
    response.delete_cookie("xeno_session",path="/");response.delete_cookie("xeno_csrf",path="/");return {"ok":True}
