import ipaddress
import re
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.models.system_setting import SystemSetting
from app.models.user import User
from app.security import create_session, passwords

router=APIRouter(prefix="/api/setup",tags=["Первичная настройка"])

class InitializeRequest(BaseModel):
    organization_name:str=Field(min_length=2,max_length=150)
    admin_username:str=Field(min_length=3,max_length=100,pattern=r"^[A-Za-z0-9_.-]+$")
    admin_password:str=Field(min_length=12,max_length=256)
    discovery_cidrs:list[str]=Field(min_length=1,max_length=20)
    timezone:str=Field(default="Europe/Moscow",max_length=80)

    @field_validator("admin_password")
    @classmethod
    def strong_password(cls,value):
        if not all(re.search(pattern,value) for pattern in (r"[a-z]",r"[A-Z]",r"\d",r"[^A-Za-z0-9]")):
            raise ValueError("Пароль должен содержать строчную и заглавную буквы, цифру и спецсимвол")
        return value

    @field_validator("discovery_cidrs")
    @classmethod
    def private_networks(cls,values):
        normalized=[]
        for value in values:
            network=ipaddress.ip_network(value.strip(),strict=False)
            if not network.is_private: raise ValueError("В onboarding разрешены только частные сети")
            if network.num_addresses>65536: raise ValueError("Сеть не должна быть шире /16")
            normalized.append(str(network))
        return sorted(set(normalized))

async def _initialized(db): return (await db.scalar(select(func.count(User.id))))>0

@router.get("/status")
async def status(db:AsyncSession=Depends(get_db)):
    ready=await _initialized(db)
    product=await db.get(SystemSetting,"product") if ready else None
    return {"initialized":ready,"organization_name":(product.value_json or {}).get("organization_name") if product else None,"version":"1.3.0"}

@router.post("/initialize",status_code=201)
async def initialize(body:InitializeRequest,request:Request,response:Response,db:AsyncSession=Depends(get_db)):
    # PostgreSQL transaction-scoped lock makes the first-admin check atomic.
    await db.execute(text("SELECT pg_advisory_xact_lock(1480935001)"))
    if await _initialized(db): raise HTTPException(409,"Первичная настройка уже выполнена")
    user=User(username=body.admin_username,password_hash=passwords.hash(body.admin_password),role="admin")
    db.add(user);await db.flush()
    db.add(SystemSetting(key="product",value_json={"organization_name":body.organization_name,"timezone":body.timezone,"initialized_at":datetime.utcnow().isoformat()}))
    db.add(SystemSetting(key="discovery",value_json={"cidrs":body.discovery_cidrs}))
    source_ip=request.headers.get("x-real-ip") or (request.client.host if request.client else "unknown")
    session,token,csrf=await create_session(user,source_ip,request.headers.get("user-agent"));db.add(session);await db.commit()
    response.set_cookie("xeno_session",token,httponly=True,secure=settings.SESSION_COOKIE_SECURE,samesite="strict",max_age=settings.SESSION_TTL_HOURS*3600,path="/")
    response.set_cookie("xeno_csrf",csrf,httponly=False,secure=settings.SESSION_COOKIE_SECURE,samesite="strict",max_age=settings.SESSION_TTL_HOURS*3600,path="/")
    return {"initialized":True,"user":{"username":user.username,"role":user.role},"csrf_token":csrf}
