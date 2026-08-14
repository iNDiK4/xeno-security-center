import secrets,uuid
from datetime import datetime,timedelta
from fastapi import APIRouter,Depends,HTTPException,Request
from pydantic import BaseModel,Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.user import ApiToken
from app.security import digest
router=APIRouter(prefix="/api/tokens",tags=["api-tokens"])
ALLOWED={"viewer":{"read"},"scan_operator":{"read","scan:write","findings:write"},"admin":{"read","scan:write","findings:write","admin"}}
class TokenCreate(BaseModel):
    name:str=Field(min_length=1,max_length=100);scopes:list[str]=Field(min_length=1,max_length=4);expires_days:int|None=Field(default=90,ge=1,le=365)
@router.get("")
async def list_tokens(request:Request,db:AsyncSession=Depends(get_db)):
    rows=(await db.scalars(select(ApiToken).where(ApiToken.user_id==request.state.user.id).order_by(ApiToken.created_at.desc()))).all()
    return [{"id":str(t.id),"name":t.name,"prefix":t.prefix,"scopes":t.scopes,"created_at":t.created_at,"expires_at":t.expires_at,"last_used_at":t.last_used_at,"revoked":t.revoked_at is not None} for t in rows]
@router.post("")
async def create_token(payload:TokenCreate,request:Request,db:AsyncSession=Depends(get_db)):
    scopes=set(payload.scopes);allowed=ALLOWED[request.state.user.role]
    if not scopes.issubset(allowed):raise HTTPException(403,"Запрошены недоступные scopes")
    raw="xeno_"+secrets.token_urlsafe(40);token=ApiToken(user_id=request.state.user.id,name=payload.name,prefix=raw[:12],token_hash=digest(raw),scopes=sorted(scopes),expires_at=datetime.utcnow()+timedelta(days=payload.expires_days) if payload.expires_days else None)
    db.add(token);await db.commit();await db.refresh(token)
    return {"id":str(token.id),"token":raw,"prefix":token.prefix,"scopes":token.scopes,"expires_at":token.expires_at,"warning":"Токен показывается только один раз"}
@router.delete("/{token_id}")
async def revoke_token(token_id:uuid.UUID,request:Request,db:AsyncSession=Depends(get_db)):
    token=await db.scalar(select(ApiToken).where(ApiToken.id==token_id,ApiToken.user_id==request.state.user.id))
    if not token:raise HTTPException(404,"Токен не найден")
    token.revoked_at=datetime.utcnow();await db.commit();return {"revoked":True}
