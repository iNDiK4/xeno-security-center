import uuid
from fastapi import APIRouter,Depends,HTTPException,Query
from sqlalchemy import select,func
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.security_event import SecurityEvent
router=APIRouter(prefix="/api/security-events",tags=["События безопасности"])
@router.get("")
async def events(page:int=Query(1,ge=1),page_size:int=Query(50,ge=1,le=200),event_type:str|None=None,acknowledged:bool|None=None,db:AsyncSession=Depends(get_db)):
    q=select(SecurityEvent).order_by(SecurityEvent.occurred_at.desc());cq=select(func.count(SecurityEvent.id))
    if event_type:q=q.where(SecurityEvent.event_type==event_type);cq=cq.where(SecurityEvent.event_type==event_type)
    if acknowledged is not None:q=q.where(SecurityEvent.acknowledged==acknowledged);cq=cq.where(SecurityEvent.acknowledged==acknowledged)
    return {"items":(await db.execute(q.offset((page-1)*page_size).limit(page_size))).scalars().all(),"total":(await db.execute(cq)).scalar() or 0}
@router.post("/{event_id}/ack")
async def ack(event_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    row=(await db.execute(select(SecurityEvent).where(SecurityEvent.id==event_id))).scalar_one_or_none()
    if not row:raise HTTPException(404,"Событие не найдено")
    row.acknowledged=True;await db.commit();return {"ok":True}
