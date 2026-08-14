import uuid
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.schedule import ScanSchedule
from app.models.scan import ScanTypeEnum

router=APIRouter(prefix="/api/schedules", tags=["Расписания"])
class ScheduleBody(BaseModel):
    name:str; target:str; scan_type:ScanTypeEnum=ScanTypeEnum.discovery
    interval_minutes:int=Field(360, ge=15, le=43200); enabled:bool=True; config:dict|None=None

@router.get("")
async def list_schedules(db:AsyncSession=Depends(get_db)):
    rows=(await db.execute(select(ScanSchedule).order_by(ScanSchedule.created_at.desc()))).scalars().all()
    return rows

@router.post("",status_code=201)
async def create_schedule(body:ScheduleBody,db:AsyncSession=Depends(get_db)):
    row=ScanSchedule(**body.model_dump(),next_run_at=datetime.utcnow())
    db.add(row);await db.commit();await db.refresh(row);return row

@router.patch("/{schedule_id}")
async def update_schedule(schedule_id:uuid.UUID,body:ScheduleBody,db:AsyncSession=Depends(get_db)):
    row=(await db.execute(select(ScanSchedule).where(ScanSchedule.id==schedule_id))).scalar_one_or_none()
    if not row: raise HTTPException(404,"Расписание не найдено")
    for k,v in body.model_dump().items():setattr(row,k,v)
    row.next_run_at=datetime.utcnow()+timedelta(minutes=row.interval_minutes)
    await db.commit();await db.refresh(row);return row

@router.delete("/{schedule_id}",status_code=204)
async def delete_schedule(schedule_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    row=(await db.execute(select(ScanSchedule).where(ScanSchedule.id==schedule_id))).scalar_one_or_none()
    if not row: raise HTTPException(404,"Расписание не найдено")
    await db.delete(row);await db.commit()
