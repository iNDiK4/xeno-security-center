import uuid
from datetime import datetime
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.asset import (Asset, Site, Zone, AssetIdentity, AssetObservation, AssetInterface,
    AssetAddress, AssetSoftware, AssetRelationship, ExposureChange, AssetTag,
    AssetTagAssignment, AssetGroup, AssetGroupMembership, SavedAssetQuery, AssetMergeSuggestion, AssetCertificate)
from app.models.service import NetworkService
from app.schemas.asset import AssetResponse, AssetListResponse
from app.services.asset_governance import group_assets, group_expression, merge_assets

router = APIRouter(prefix="/api/assets", tags=["Активы"])

class SiteInput(BaseModel):
    name: str = Field(min_length=1,max_length=150); description: str|None=None; location: str|None=None
class ZoneInput(BaseModel):
    name: str = Field(min_length=1,max_length=150); site_id: uuid.UUID|None=None; description: str|None=None; cidrs:list[str]=Field(default_factory=list); trust_level:Literal["untrusted","dmz","internal","restricted"]="internal"
class AssetContextInput(BaseModel):
    display_name:str|None=None; owner:str|None=None; business_unit:str|None=None; environment:str|None=None
    criticality:Literal["low","medium","high","critical"]|None=None; lifecycle_status:Literal["active","inactive","retired","quarantined"]|None=None; site_id:uuid.UUID|None=None; zone_id:uuid.UUID|None=None
    department:str|None=None; location:str|None=None; managed:bool|None=None; notes:str|None=None
class RelationshipInput(BaseModel):
    target_asset_id:uuid.UUID; relationship_type:str=Field(min_length=1,max_length=50); confidence:float=Field(default=.8,ge=0,le=1)
class TagInput(BaseModel):
    name:str=Field(min_length=1,max_length=100);color:str=Field(default="slate",max_length=20)
class GroupInput(BaseModel):
    name:str=Field(min_length=1,max_length=150);description:str|None=None;group_type:Literal["static","dynamic"]="static";rules:dict|None=None
class GroupMembersInput(BaseModel): asset_ids:list[uuid.UUID]=Field(min_length=1,max_length=500)
class SavedQueryInput(BaseModel):
    name:str=Field(min_length=1,max_length=150);filters:dict=Field(default_factory=dict);shared:bool=False
class MergeInput(BaseModel): source_asset_id:uuid.UUID;target_asset_id:uuid.UUID
class SplitInput(BaseModel):
    display_name:str=Field(min_length=1,max_length=255);ip_address:str=Field(min_length=1,max_length=45)
    identity_ids:list[uuid.UUID]=Field(default_factory=list,max_length=100);address_ids:list[uuid.UUID]=Field(default_factory=list,max_length=100)
class AssetTagsInput(BaseModel): tag_ids:list[uuid.UUID]=Field(max_length=100)

@router.get("",response_model=AssetListResponse)
async def list_assets(page:int=Query(1,ge=1),page_size:int=Query(20,ge=1,le=100),search:str|None=None,site_id:uuid.UUID|None=None,zone_id:uuid.UUID|None=None,include_archived:bool=False,db:AsyncSession=Depends(get_db)):
    filters=[]
    if not include_archived: filters.append(Asset.archived_at.is_(None))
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

@router.get("/taxonomy/tags")
async def list_tags(db:AsyncSession=Depends(get_db)):
    rows=(await db.execute(select(AssetTag).order_by(AssetTag.name))).scalars().all()
    return [{"id":str(x.id),"name":x.name,"color":x.color} for x in rows]

@router.post("/taxonomy/tags",status_code=201)
async def create_tag(body:TagInput,db:AsyncSession=Depends(get_db)):
    row=AssetTag(**body.model_dump());db.add(row);await db.commit();await db.refresh(row)
    return {"id":str(row.id),"name":row.name,"color":row.color}

@router.get("/groups")
async def list_groups(db:AsyncSession=Depends(get_db)):
    rows=(await db.execute(select(AssetGroup).order_by(AssetGroup.name))).scalars().all();result=[]
    for row in rows:
        members=await group_assets(db,row)
        result.append({"id":str(row.id),"name":row.name,"description":row.description,"group_type":row.group_type,"rules":row.rules,"asset_count":len(members)})
    return result

@router.post("/groups",status_code=201)
async def create_group(body:GroupInput,request:Request,db:AsyncSession=Depends(get_db)):
    if body.group_type=="dynamic":
        try:group_expression(body.rules or {})
        except ValueError as exc:raise HTTPException(400,str(exc))
    row=AssetGroup(**body.model_dump(),created_by=request.state.user.username);db.add(row);await db.commit();await db.refresh(row)
    return {"id":str(row.id)}

@router.get("/groups/{group_id}/assets",response_model=list[AssetResponse])
async def list_group_assets(group_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    group=await db.get(AssetGroup,group_id)
    if not group:raise HTTPException(404,"Группа не найдена")
    return await group_assets(db,group)

@router.post("/groups/{group_id}/members")
async def add_group_members(group_id:uuid.UUID,body:GroupMembersInput,db:AsyncSession=Depends(get_db)):
    group=await db.get(AssetGroup,group_id)
    if not group:raise HTTPException(404,"Группа не найдена")
    if group.group_type!="static":raise HTTPException(409,"Состав dynamic group определяется правилами")
    existing=set((await db.execute(select(AssetGroupMembership.asset_id).where(AssetGroupMembership.group_id==group_id,AssetGroupMembership.asset_id.in_(body.asset_ids)))).scalars())
    valid=set((await db.execute(select(Asset.id).where(Asset.id.in_(body.asset_ids)))).scalars())
    for member_id in valid-existing:db.add(AssetGroupMembership(group_id=group_id,asset_id=member_id))
    await db.commit();return {"added":len(valid-existing),"unknown":len(set(body.asset_ids)-valid)}

@router.get("/saved-queries")
async def list_saved_queries(db:AsyncSession=Depends(get_db)):
    rows=(await db.execute(select(SavedAssetQuery).order_by(SavedAssetQuery.created_at.desc()))).scalars().all()
    return [{"id":str(x.id),"name":x.name,"owner":x.owner,"filters":x.filters,"shared":x.shared} for x in rows]

@router.post("/saved-queries",status_code=201)
async def create_saved_query(body:SavedQueryInput,request:Request,db:AsyncSession=Depends(get_db)):
    try:group_expression(body.filters)
    except ValueError as exc:raise HTTPException(400,str(exc))
    row=SavedAssetQuery(**body.model_dump(),owner=request.state.user.username);db.add(row);await db.commit();await db.refresh(row)
    return {"id":str(row.id)}

@router.get("/saved-queries/{query_id}/assets",response_model=list[AssetResponse])
async def run_saved_query(query_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    row=await db.get(SavedAssetQuery,query_id)
    if not row:raise HTTPException(404,"Сохранённый запрос не найден")
    return (await db.execute(select(Asset).where(group_expression(row.filters),Asset.archived_at.is_(None)).order_by(Asset.last_seen.desc()).limit(500))).scalars().all()

@router.delete("/saved-queries/{query_id}",status_code=204)
async def delete_saved_query(query_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    row=await db.get(SavedAssetQuery,query_id)
    if not row:raise HTTPException(404,"Сохранённый запрос не найден")
    await db.delete(row);await db.commit()

@router.delete("/groups/{group_id}",status_code=204)
async def delete_group(group_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    row=await db.get(AssetGroup,group_id)
    if not row:raise HTTPException(404,"Группа не найдена")
    await db.delete(row);await db.commit()

@router.get("/merge-suggestions")
async def list_merge_suggestions(status:str="pending",db:AsyncSession=Depends(get_db)):
    rows=(await db.execute(select(AssetMergeSuggestion).where(AssetMergeSuggestion.status==status).order_by(AssetMergeSuggestion.confidence.desc()))).scalars().all()
    return [{"id":str(x.id),"source_asset_id":str(x.source_asset_id),"target_asset_id":str(x.target_asset_id),"confidence":x.confidence,"reasons":x.reasons,"status":x.status,"created_at":x.created_at} for x in rows]

@router.post("/merge")
async def merge_asset_records(body:MergeInput,request:Request,db:AsyncSession=Depends(get_db)):
    source=await db.get(Asset,body.source_asset_id);target=await db.get(Asset,body.target_asset_id)
    if not source or not target:raise HTTPException(404,"Один из активов не найден")
    actor=request.state.user.username
    try:await merge_assets(db,source,target,actor)
    except ValueError as exc:raise HTTPException(409,str(exc))
    db.add(ExposureChange(asset_id=target.id,change_type="assets_merged",severity="info",source="operator",details={"source_asset_id":str(source.id),"target_asset_id":str(target.id),"actor":actor,"non_destructive":True}));await db.commit()
    return {"merged":True,"canonical_asset_id":str(target.id),"historical_asset_id":str(source.id)}

@router.post("/merge-suggestions/{suggestion_id}/dismiss")
async def dismiss_merge_suggestion(suggestion_id:uuid.UUID,request:Request,db:AsyncSession=Depends(get_db)):
    row=await db.get(AssetMergeSuggestion,suggestion_id)
    if not row or row.status!="pending":raise HTTPException(404,"Активное предложение не найдено")
    row.status="dismissed";row.resolved_at=datetime.utcnow();row.resolved_by=request.state.user.username;await db.commit()
    return {"dismissed":True}

@router.post("/{asset_id}/split",status_code=201)
async def split_asset(asset_id:uuid.UUID,body:SplitInput,db:AsyncSession=Depends(get_db)):
    source=await db.get(Asset,asset_id)
    if not source:raise HTTPException(404,"Актив не найден")
    if await db.scalar(select(Asset.id).where(Asset.ip_address==body.ip_address)):raise HTTPException(409,"Актив с таким основным IP уже существует")
    if not body.identity_ids and not body.address_ids:raise HTTPException(400,"Укажите идентификаторы или адреса для отделения")
    target=Asset(ip_address=body.ip_address,hostname="",display_name=body.display_name,criticality=source.criticality,identity_confidence=.8,site_id=source.site_id,zone_id=source.zone_id,environment=source.environment,last_observation_at=datetime.utcnow())
    db.add(target);await db.flush()
    identities=(await db.execute(select(AssetIdentity).where(AssetIdentity.asset_id==source.id,AssetIdentity.id.in_(body.identity_ids)))).scalars().all()
    addresses=(await db.execute(select(AssetAddress).where(AssetAddress.asset_id==source.id,AssetAddress.id.in_(body.address_ids)))).scalars().all()
    for row in identities:row.asset_id=target.id
    for row in addresses:row.asset_id=target.id;row.interface_id=None
    db.add(AssetRelationship(source_asset_id=source.id,target_asset_id=target.id,relationship_type="split_from",confidence=1,source="operator"))
    db.add(ExposureChange(asset_id=target.id,change_type="asset_split",severity="info",source="operator",details={"source_asset_id":str(source.id)}));await db.commit()
    return {"asset_id":str(target.id),"moved_identities":len(identities),"moved_addresses":len(addresses)}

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
    tags=(await db.execute(select(AssetTag).join(AssetTagAssignment,AssetTagAssignment.tag_id==AssetTag.id).where(AssetTagAssignment.asset_id==asset_id).order_by(AssetTag.name))).scalars().all()
    certificates=(await db.execute(select(AssetCertificate).where(AssetCertificate.asset_id==asset_id).order_by(AssetCertificate.is_current.desc(),AssetCertificate.last_seen.desc()))).scalars().all()
    outgoing=(await db.execute(select(AssetRelationship).where(AssetRelationship.source_asset_id==asset_id))).scalars().all(); incoming=(await db.execute(select(AssetRelationship).where(AssetRelationship.target_asset_id==asset_id))).scalars().all()
    site=(await db.execute(select(Site).where(Site.id==asset.site_id))).scalar_one_or_none() if asset.site_id else None; zone=(await db.execute(select(Zone).where(Zone.id==asset.zone_id))).scalar_one_or_none() if asset.zone_id else None
    return {"asset":AssetResponse.model_validate(asset).model_dump(mode="json"),"context":{"site":{"id":str(site.id),"name":site.name} if site else None,"zone":{"id":str(zone.id),"name":zone.name,"trust_level":zone.trust_level} if zone else None,"lifecycle_status":asset.lifecycle_status},
      "interfaces":[{"id":str(x.id),"name":x.name,"mac_address":x.mac_address,"type":x.interface_type,"vendor":x.vendor,"first_seen":x.first_seen,"last_seen":x.last_seen} for x in interfaces],
      "addresses":[{"id":str(x.id),"interface_id":str(x.interface_id) if x.interface_id else None,"address":x.address,"type":x.address_type,"primary":x.is_primary,"public":x.is_public,"source":x.source,"first_seen":x.first_seen,"last_seen":x.last_seen} for x in addresses],
      "software":[{"id":str(x.id),"name":x.name,"version":x.version,"vendor":x.vendor,"cpe":x.cpe,"source":x.source} for x in software],
      "services":[{"id":str(x.id),"protocol":x.protocol,"port":x.port,"state":x.state,"service":x.service,"product":x.product,"version":x.version,"cpe":x.cpe,"exposed":x.exposed} for x in services],
      "identities":[{"id":str(x.id),"kind":x.kind,"value":x.value,"source":x.source,"confidence":x.confidence,"last_seen":x.last_seen} for x in identities],
      "tags":[{"id":str(x.id),"name":x.name,"color":x.color} for x in tags],
      "certificates":[{"id":str(x.id),"port":x.port,"fingerprint":x.fingerprint,"subject":x.subject,"issuer":x.issuer,"serial":x.serial,"not_before":x.not_before,"not_after":x.not_after,"current":x.is_current,"source":x.source,"first_seen":x.first_seen,"last_seen":x.last_seen} for x in certificates],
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

@router.put("/{asset_id}/tags")
async def replace_asset_tags(asset_id:uuid.UUID,body:AssetTagsInput,db:AsyncSession=Depends(get_db)):
    if not await db.get(Asset,asset_id):raise HTTPException(404,"Актив не найден")
    valid=set((await db.execute(select(AssetTag.id).where(AssetTag.id.in_(body.tag_ids)))).scalars()) if body.tag_ids else set()
    if len(valid)!=len(set(body.tag_ids)):raise HTTPException(400,"Один или несколько тегов не существуют")
    existing=(await db.execute(select(AssetTagAssignment).where(AssetTagAssignment.asset_id==asset_id))).scalars().all()
    for row in existing:
        if row.tag_id not in valid:await db.delete(row)
    current={row.tag_id for row in existing}
    for tag_id in valid-current:db.add(AssetTagAssignment(asset_id=asset_id,tag_id=tag_id))
    await db.commit();return {"tag_ids":[str(x) for x in valid]}

@router.get("/{asset_id}",response_model=AssetResponse)
async def get_asset(asset_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    asset=(await db.execute(select(Asset).where(Asset.id==asset_id))).scalar_one_or_none()
    if not asset: raise HTTPException(404,"Актив не найден")
    return asset

@router.delete("/{asset_id}",status_code=204)
async def delete_asset(asset_id:uuid.UUID,request:Request,db:AsyncSession=Depends(get_db)):
    asset=(await db.execute(select(Asset).where(Asset.id==asset_id))).scalar_one_or_none()
    if not asset: raise HTTPException(404,"Актив не найден")
    asset.lifecycle_status="retired";asset.archived_at=datetime.utcnow();asset.archived_by=request.state.user.username
    db.add(ExposureChange(asset_id=asset.id,change_type="asset_archived",severity="info",source="operator"));await db.commit()

@router.post("/{asset_id}/restore")
async def restore_asset(asset_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    asset=await db.get(Asset,asset_id)
    if not asset:raise HTTPException(404,"Актив не найден")
    if asset.merged_into_id:raise HTTPException(409,"Объединённый дубликат восстанавливается через split")
    asset.lifecycle_status="active";asset.archived_at=None;asset.archived_by=None
    db.add(ExposureChange(asset_id=asset.id,change_type="asset_restored",severity="info",source="operator"));await db.commit()
    return {"restored":True}
