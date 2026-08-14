import secrets

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.user import User
from app.security import passwords

router = APIRouter(prefix="/api/users", tags=["users"])


class UserCreate(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,100}$")
    password: str = Field(min_length=12, max_length=256)
    role: str = Field(pattern=r"^(admin|scan_operator|viewer)$")


@router.get("")
async def list_users(request: Request, db: AsyncSession = Depends(get_db)):
    if request.state.user.role != "admin": raise HTTPException(403, "Требуется администратор")
    rows = (await db.scalars(select(User).order_by(User.username))).all()
    return [{"id": str(u.id), "username": u.username, "role": u.role, "active": u.is_active, "mfa_enabled": u.mfa_enabled} for u in rows]


@router.post("")
async def create_user(payload: UserCreate, db: AsyncSession = Depends(get_db)):
    if await db.scalar(select(User.id).where(User.username == payload.username)): raise HTTPException(409, "Пользователь уже существует")
    user = User(username=payload.username, password_hash=passwords.hash(payload.password), role=payload.role)
    db.add(user); await db.commit(); await db.refresh(user)
    return {"id": str(user.id), "username": user.username, "role": user.role}


@router.post("/me/mfa/setup")
async def setup_mfa(request: Request, db: AsyncSession = Depends(get_db)):
    user = await db.get(User, request.state.user.id)
    user.mfa_secret = pyotp.random_base32(); user.mfa_enabled = False
    await db.commit()
    return {"secret": user.mfa_secret, "provisioning_uri": pyotp.TOTP(user.mfa_secret).provisioning_uri(user.username, issuer_name="XENO Security")}


class MFAVerify(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


@router.post("/me/mfa/enable")
async def enable_mfa(payload: MFAVerify, request: Request, db: AsyncSession = Depends(get_db)):
    user = await db.get(User, request.state.user.id)
    if not user.mfa_secret or not pyotp.TOTP(user.mfa_secret).verify(payload.code, valid_window=1): raise HTTPException(400, "Неверный код")
    user.mfa_enabled = True; await db.commit()
    return {"enabled": True}
