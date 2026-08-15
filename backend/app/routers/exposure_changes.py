import uuid
from datetime import datetime,timedelta,timezone
from fastapi import APIRouter,Depends,HTTPException,Query
from sqlalchemy import select,func
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.asset import Asset,ExposureChange
router=APIRouter(prefix="/api/exposure-changes",tags=["Изменения поверхности атаки"])

def period(days:int,since:datetime|None,until:datetime|None):
    if since and since.tzinfo:since=since.astimezone(timezone.utc).replace(tzinfo=None)
    if until and until.tzinfo:until=until.astimezone(timezone.utc).replace(tzinfo=None)
    end=until or datetime.utcnow();start=since or end-timedelta(days=days)
    if start>=end:raise HTTPException(400,"Начало периода должно быть раньше окончания")
    if end-start>timedelta(days=366):raise HTTPException(400,"Период не может превышать 366 дней")
    return start,end

@router.get("")
async def list_changes(asset_id:uuid.UUID|None=None,severity:str|None=None,change_type:str|None=None,days:int=Query(30,ge=1,le=365),since:datetime|None=None,until:datetime|None=None,page:int=Query(1,ge=1),page_size:int=Query(50,ge=1,le=200),db:AsyncSession=Depends(get_db)):
    start,end=period(days,since,until);filters=[ExposureChange.detected_at>=start,ExposureChange.detected_at<=end]
    if asset_id:filters.append(ExposureChange.asset_id==asset_id)
    if severity:filters.append(ExposureChange.severity==severity)
    if change_type:filters.append(ExposureChange.change_type==change_type)
    total=(await db.execute(select(func.count()).select_from(ExposureChange).where(*filters))).scalar() or 0
    rows=(await db.execute(select(ExposureChange,Asset).outerjoin(Asset,Asset.id==ExposureChange.asset_id).where(*filters).order_by(ExposureChange.detected_at.desc()).offset((page-1)*page_size).limit(page_size))).all()
    return {"items":[{"id":str(c.id),"asset_id":str(c.asset_id) if c.asset_id else None,"asset_name":(a.display_name or a.hostname or a.ip_address) if a else "Архивный актив","change_type":c.change_type,"severity":c.severity,"field":c.field,"old_value":c.old_value,"new_value":c.new_value,"source":c.source,"scan_id":str(c.scan_id) if c.scan_id else None,"details":c.details,"detected_at":c.detected_at} for c,a in rows],"total":total,"page":page,"page_size":page_size,"since":start,"until":end}

@router.get("/summary")
async def summary(days:int=Query(30,ge=1,le=365),since:datetime|None=None,until:datetime|None=None,db:AsyncSession=Depends(get_db)):
    start,end=period(days,since,until);window=[ExposureChange.detected_at>=start,ExposureChange.detected_at<=end]
    severity=(await db.execute(select(ExposureChange.severity,func.count()).where(*window).group_by(ExposureChange.severity))).all()
    types=(await db.execute(select(ExposureChange.change_type,func.count()).where(*window).group_by(ExposureChange.change_type).order_by(func.count().desc()))).all()
    return {"since":start,"until":end,"total":sum(x[1] for x in severity),"by_severity":dict(severity),"by_type":dict(types)}
