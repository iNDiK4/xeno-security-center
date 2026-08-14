import uuid
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.asset import (Asset, Site, Zone, AssetIdentity, AssetObservation, AssetInterface,
    AssetAddress, AssetSoftware, AssetRelationship, ExposureChange)
from app.models.service import NetworkService
from app.schemas.asset import AssetResponse, AssetListResponse

router = APIRouter(prefix="/api/assets", tags=["Активы"])

class SiteInput(BaseModel):
    name: str = Field(min_length=1,max_length=150); description: str|None=None; location: str|None=None
class ZoneInput(BaseModel):
    name: str = Field(min_length=1,max_length=150); site_id: uuid.UUID|None=None; description: str|None=None; cidrs:list[str]=Field(default_factory=list); trust_level:Literal["untrusted","dmz","internal","restricted"]="internal"
class AssetContextInput(BaseModel):
    display_name:str|None=None; owner:str|None=None; business_unit:str|None=None; environment:str|None=None
    criticality:Literal["low","medium","high","critical"]|None=None; lifecycle_status:Literal["active","inactive","retired","quarantined"]|None=None; site_id:uuid.UUID|None=None; zone_id:uuid.UUID|None=None
class RelationshipInput(BaseModel):
    target_asset_id:uuid.UUID; relationship_type:str=Field(min_length=1,max_length=50); confidence:float=Field(default=.8,ge=0,le=1)

@router.get("",response_model=AssetListResponse)
async def list_assets(page:int=Query(1,ge=1),page_size:int=Query(20,ge=1,le=100),search:str|None=None,site_id:uuid.UUID|None=None,zone_id:uuid.UUID|None=None,db:AsyncSession=Depends(get_db)):
    filters=[]
    if search:
        p=f"%{search}%"; filters.append((Asset.hostname.ilike(p))|(Asset.ip_address.ilike(p))|(Asset.display_name.ilike(p)))
    if site_id: filters.append(Asset.site_id==site_id)
    if zone_id: filters.append(Asset.zone_id==zone_id)
    total=(await db.execute(select(func.count(Asset.id)).where(*filters))).scalar() or 0
    items=(await db.execute(select(Asset).where(*filters).order_by(Asset.last_seen.desc()).offset((page-1)*page_size).limit(page_size))).scalars().all()
    return AssetListResponse(items=items,total=total,page=page,page_size=page_size)

@router.get("/taxonomy/sites")
async def list_sites(db:AsyncSession=Depends(get_db)):
    rows=(await db.execute(select(Site).order_by(Site.name))).scalars().all()
    return [{"id":str(x.id),"name":x.name,"description":x.description,"location":x.location} for x in rows]

@router.post("/taxonomy/sites",status_code=201)
async def create_site(body:SiteInput,db:AsyncSession=Depends(get_db)):
    row=Site(**body.model_dump()); db.add(row); await db.commit(); await db.refresh(row)
    return {"id":str(row.id),**body.model_dump()}

@router.get("/taxonomy/zones")
async def list_zones(db:AsyncSession=Depends(get_db)):
    rows=(await db.execute(select(Zone).order_by(Zone.name))).scalars().all()
    return [{"id":str(x.id),"site_id":str(x.site_id) if x.site_id else None,"name":x.name,"description":x.description,"cidrs":x.cidrs or [],"trust_level":x.trust_level} for x in rows]

@router.post("/taxonomy/zones",status_code=201)
async def create_zone(body:ZoneInput,db:AsyncSession=Depends(get_db)):
    if body.site_id and not (await db.execute(select(Site.id).where(Site.id==body.site_id))).scalar_one_or_none(): raise HTTPException(400,"Указанный сайт не существует")
    row=Zone(**body.model_dump()); db.add(row); await db.commit(); await db.refresh(row)
    return {"id":str(row.id),**body.model_dump(mode="json")}

@router.get("/{asset_id}/inventory")
async def get_asset_inventory(asset_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    asset=(await db.execute(select(Asset).where(Asset.id==asset_id))).scalar_one_or_none()
    if not asset: raise HTTPException(404,"Актив не найден")
    async def owned(model,order=None):
        q=select(model).where(model.asset_id==asset_id)
        if order is not None:q=q.order_by(order)
        return (await db.execute(q)).scalars().all()
    interfaces=await owned(AssetInterface,AssetInterface.name); addresses=await owned(AssetAddress,AssetAddress.address)
    software=await owned(AssetSoftware,AssetSoftware.name); services=await owned(NetworkService,NetworkService.port); identities=await owned(AssetIdentity,AssetIdentity.kind)
    observations=(await db.execute(select(AssetObservation).where(AssetObservation.asset_id==asset_id).order_by(AssetObservation.observed_at.desc()).limit(50))).scalars().all()
    outgoing=(await db.execute(select(AssetRelationship).where(AssetRelationship.source_asset_id==asset_id))).scalars().all(); incoming=(await db.execute(select(AssetRelationship).where(AssetRelationship.target_asset_id==asset_id))).scalars().all()
    site=(await db.execute(select(Site).where(Site.id==asset.site_id))).scalar_one_or_none() if asset.site_id else None; zone=(await db.execute(select(Zone).where(Zone.id==asset.zone_id))).scalar_one_or_none() if asset.zone_id else None
    return {"asset":AssetResponse.model_validate(asset).model_dump(mode="json"),"context":{"site":{"id":str(site.id),"name":site.name} if site else None,"zone":{"id":str(zone.id),"name":zone.name,"trust_level":zone.trust_level} if zone else None,"lifecycle_status":asset.lifecycle_status},
      "interfaces":[{"id":str(x.id),"name":x.name,"mac_address":x.mac_address,"type":x.interface_type,"vendor":x.vendor,"first_seen":x.first_seen,"last_seen":x.last_seen} for x in interfaces],
      "addresses":[{"id":str(x.id),"interface_id":str(x.interface_id) if x.interface_id else None,"address":x.address,"type":x.address_type,"primary":x.is_primary,"public":x.is_public,"source":x.source,"first_seen":x.first_seen,"last_seen":x.last_seen} for x in addresses],
      "software":[{"id":str(x.id),"name":x.name,"version":x.version,"vendor":x.vendor,"cpe":x.cpe,"source":x.source} for x in software],
      "services":[{"id":str(x.id),"protocol":x.protocol,"port":x.port,"state":x.state,"service":x.service,"product":x.product,"version":x.version,"cpe":x.cpe,"exposed":x.exposed} for x in services],
      "identities":[{"kind":x.kind,"value":x.value,"source":x.source,"confidence":x.confidence,"last_seen":x.last_seen} for x in identities],
      "observations":[{"source":x.source,"observed_at":x.observed_at,"scan_id":str(x.scan_id) if x.scan_id else None} for x in observations],
      "relationships":[{"id":str(x.id),"direction":"outgoing","asset_id":str(x.target_asset_id),"type":x.relationship_type,"confidence":x.confidence} for x in outgoing]+[{"id":str(x.id),"direction":"incoming","asset_id":str(x.source_asset_id),"type":x.relationship_type,"confidence":x.confidence} for x in incoming]}

@router.patch("/{asset_id}/context")
async def update_asset_context(asset_id:uuid.UUID,body:AssetContextInput,db:AsyncSession=Depends(get_db)):
    asset=(await db.execute(select(Asset).where(Asset.id==asset_id))).scalar_one_or_none()
    if not asset: raise HTTPException(404,"Актив не найден")
    if body.site_id and not (await db.execute(select(Site.id).where(Site.id==body.site_id))).scalar_one_or_none(): raise HTTPException(400,"Указанный сайт не существует")
    if body.zone_id:
        zone=(await db.execute(select(Zone).where(Zone.id==body.zone_id))).scalar_one_or_none()
        if not zone: raise HTTPException(400,"Указанная зона не существует")
        if body.site_id and zone.site_id!=body.site_id: raise HTTPException(400,"Зона не принадлежит указанному сайту")
    changes={}
    for key,value in body.model_dump(exclude_unset=True).items():
        old=getattr(asset,key)
        if str(old)!=str(value): changes[key]={"old":str(old) if old is not None else None,"new":str(value) if value is not None else None}; setattr(asset,key,value)
    if changes: db.add(ExposureChange(asset_id=asset.id,change_type="business_context_changed",severity="info",field="context",source="operator",details=changes))
    await db.commit(); return {"updated":bool(changes),"changes":changes}

@router.post("/{asset_id}/relationships",status_code=201)
async def create_relationship(asset_id:uuid.UUID,body:RelationshipInput,db:AsyncSession=Depends(get_db)):
    if asset_id==body.target_asset_id: raise HTTPException(400,"Актив нельзя связать с самим собой")
    if len((await db.execute(select(Asset.id).where(Asset.id.in_([asset_id,body.target_asset_id])))).scalars().all())!=2: raise HTTPException(404,"Один из активов не найден")
    row=AssetRelationship(source_asset_id=asset_id,target_asset_id=body.target_asset_id,relationship_type=body.relationship_type,confidence=body.confidence); db.add(row); await db.commit(); await db.refresh(row); return {"id":str(row.id)}

@router.get("/{asset_id}",response_model=AssetResponse)
async def get_asset(asset_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    asset=(await db.execute(select(Asset).where(Asset.id==asset_id))).scalar_one_or_none()
    if not asset: raise HTTPException(404,"Актив не найден")
    return asset

@router.delete("/{asset_id}",status_code=204)
async def delete_asset(asset_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    asset=(await db.execute(select(Asset).where(Asset.id==asset_id))).scalar_one_or_none()
    if not asset: raise HTTPException(404,"Актив не найден")
    await db.delete(asset); await db.commit()
