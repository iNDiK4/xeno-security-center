import uuid
from datetime import datetime,timedelta
from fastapi import APIRouter,Depends,Query
from sqlalchemy import select,func
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.asset import Asset,ExposureChange
router=APIRouter(prefix="/api/exposure-changes",tags=["Изменения поверхности атаки"])

@router.get("")
async def list_changes(asset_id:uuid.UUID|None=None,severity:str|None=None,change_type:str|None=None,days:int=Query(30,ge=1,le=365),page:int=Query(1,ge=1),page_size:int=Query(50,ge=1,le=200),db:AsyncSession=Depends(get_db)):
    filters=[ExposureChange.detected_at>=datetime.utcnow()-timedelta(days=days)]
    if asset_id:filters.append(ExposureChange.asset_id==asset_id)
    if severity:filters.append(ExposureChange.severity==severity)
    if change_type:filters.append(ExposureChange.change_type==change_type)
    total=(await db.execute(select(func.count()).select_from(ExposureChange).where(*filters))).scalar() or 0
    rows=(await db.execute(select(ExposureChange,Asset).outerjoin(Asset,Asset.id==ExposureChange.asset_id).where(*filters).order_by(ExposureChange.detected_at.desc()).offset((page-1)*page_size).limit(page_size))).all()
    return {"items":[{"id":str(c.id),"asset_id":str(c.asset_id) if c.asset_id else None,"asset_name":(a.display_name or a.hostname or a.ip_address) if a else "Удалённый актив","change_type":c.change_type,"severity":c.severity,"field":c.field,"old_value":c.old_value,"new_value":c.new_value,"source":c.source,"scan_id":str(c.scan_id) if c.scan_id else None,"details":c.details,"detected_at":c.detected_at} for c,a in rows],"total":total,"page":page,"page_size":page_size}

@router.get("/summary")
async def summary(days:int=Query(30,ge=1,le=365),db:AsyncSession=Depends(get_db)):
    since=datetime.utcnow()-timedelta(days=days); severity=(await db.execute(select(ExposureChange.severity,func.count()).where(ExposureChange.detected_at>=since).group_by(ExposureChange.severity))).all(); types=(await db.execute(select(ExposureChange.change_type,func.count()).where(ExposureChange.detected_at>=since).group_by(ExposureChange.change_type).order_by(func.count().desc()))).all()
    return {"days":days,"total":sum(x[1] for x in severity),"by_severity":dict(severity),"by_type":dict(types)}
