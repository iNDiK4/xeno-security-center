import uuid
from fastapi import APIRouter,Depends,HTTPException
from pydantic import BaseModel,Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.external_scope import ExternalScope
router=APIRouter(prefix="/api/external-scopes",tags=["Внешний контур"])
class ScopeCreate(BaseModel):
    target:str=Field(min_length=3,max_length=255);display_name:str=Field(min_length=2,max_length=255)
    confirmation_method:str|None=None;confirmation_evidence:str|None=None
@router.get("")
async def list_scopes(db:AsyncSession=Depends(get_db)):
    return (await db.execute(select(ExternalScope).order_by(ExternalScope.created_at.desc()))).scalars().all()
@router.post("",status_code=201)
async def create_scope(body:ScopeCreate,db:AsyncSession=Depends(get_db)):
    if (await db.execute(select(ExternalScope).where(ExternalScope.target==body.target))).scalar_one_or_none():raise HTTPException(409,"Цель уже существует")
    row=ExternalScope(target=body.target,display_name=body.display_name,confirmation_method=body.confirmation_method,confirmation_evidence=body.confirmation_evidence,allowed_checks={"passive":True,"ports":False,"web":False})
    db.add(row);await db.commit();await db.refresh(row);return row
@router.post("/{scope_id}/confirm")
async def confirm_scope(scope_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    row=(await db.execute(select(ExternalScope).where(ExternalScope.id==scope_id))).scalar_one_or_none()
    if not row:raise HTTPException(404,"Контур не найден")
    if not row.confirmation_method or not row.confirmation_evidence:raise HTTPException(400,"Сначала требуется доказательство владения DNS/файлом или документом")
    row.ownership_confirmed=True;row.enabled=True;row.allowed_checks={"passive":True,"ports":True,"web":True,"password_audit":False}
    await db.commit();return {"confirmed":True,"target":row.target,"allowed_checks":row.allowed_checks}
