import ipaddress
import secrets
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.models.asset import Asset, Site
from app.models.collector import Collector, CollectorEnrollment
from app.models.finding import Finding, SeverityEnum
from app.models.scan import ScanJob, ScanStatusEnum, ScanTypeEnum
from app.models.service import NetworkService
from app.security import digest
from app.services.asset_resolver import resolve_asset
from app.services.cve_enrichment import enrich_finding
from app.services.finding_ingestion import ingest_finding
from app.services.risk_engine import calculate_risk

admin_router=APIRouter(prefix="/api/collectors",tags=["collectors"])
agent_router=APIRouter(prefix="/api/collector",tags=["collector-agent"])

class EnrollmentCreate(BaseModel):
    name:str=Field(pattern=r"^[A-Za-z0-9_.-]{3,150}$");site_id:uuid.UUID|None=None;ttl_minutes:int=Field(default=30,ge=5,le=1440)
class EnrollRequest(BaseModel):
    enrollment_token:str=Field(min_length=32,max_length=300);version:str=Field(min_length=1,max_length=50);capabilities:list[str]=Field(default_factory=list,max_length=30)
class ServiceInput(BaseModel):
    port:int=Field(ge=1,le=65535);protocol:str=Field(default="tcp",pattern="^(tcp|udp)$");service:str=Field(default="unknown",max_length=100);product:str|None=Field(default=None,max_length=200);version:str|None=Field(default=None,max_length=100)
class AssetInput(BaseModel):
    ip:str=Field(max_length=45);hostname:str=Field(default="",max_length=255);mac:str|None=Field(default=None,max_length=32);services:list[ServiceInput]=Field(default_factory=list,max_length=1000)
class FindingInput(BaseModel):
    target_ip:str=Field(max_length=45);title:str=Field(min_length=3,max_length=500);description:str=Field(default="",max_length=10000);severity:SeverityEnum
    engine:str=Field(default="collector",max_length=50);confidence:float=Field(default=.8,ge=0,le=1);cve_ids:list[str]=Field(default_factory=list,max_length=50)
    cvss_score:float|None=Field(default=None,ge=0,le=10);evidence:str|None=Field(default=None,max_length=20000);remediation:str|None=Field(default=None,max_length=10000)
class Submission(BaseModel):
    assets:list[AssetInput]=Field(default_factory=list,max_length=500);findings:list[FindingInput]=Field(default_factory=list,max_length=2000)

def source_ip(request:Request):return request.headers.get("x-real-ip") or (request.client.host if request.client else None)
def address_allowed(value:str)->bool:
    try:address=ipaddress.ip_address(value)
    except ValueError:return False
    return any(address in ipaddress.ip_network(cidr,strict=False) for cidr in settings.ALLOWED_CIDRS)

async def collector_auth(request:Request,authorization:str=Header(default=""),db:AsyncSession=Depends(get_db)):
    raw=authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
    if not raw:raise HTTPException(401,"Требуется токен коллектора")
    row=await db.scalar(select(Collector).where(Collector.token_hash==digest(raw),Collector.is_active.is_(True)))
    if not row:raise HTTPException(401,"Токен коллектора недействителен")
    row.last_seen_at=datetime.utcnow();row.source_ip=source_ip(request)
    request.state.user=SimpleNamespace(username=f"collector:{row.name}",role="collector")
    request.state.auth_type="collector";request.state.collector_id=row.id;return row

@admin_router.get("")
async def list_collectors(request:Request,db:AsyncSession=Depends(get_db)):
    if request.state.user.role!="admin":raise HTTPException(403,"Требуется администратор")
    rows=(await db.scalars(select(Collector).order_by(Collector.name))).all()
    return [{"id":x.id,"name":x.name,"site_id":x.site_id,"version":x.version,"capabilities":x.capabilities,"active":x.is_active,"source_ip":x.source_ip,"enrolled_at":x.enrolled_at,"last_seen_at":x.last_seen_at} for x in rows]

@admin_router.post("/enrollments",status_code=201)
async def create_enrollment(body:EnrollmentCreate,request:Request,db:AsyncSession=Depends(get_db)):
    if request.state.user.role!="admin":raise HTTPException(403,"Требуется администратор")
    if body.site_id and not await db.get(Site,body.site_id):raise HTTPException(422,"Площадка не найдена")
    if await db.scalar(select(Collector.id).where(Collector.name==body.name,Collector.is_active.is_(True))):raise HTTPException(409,"Активный коллектор с таким именем уже существует")
    raw="xeno_enroll_"+secrets.token_urlsafe(40);row=CollectorEnrollment(name=body.name,site_id=body.site_id,token_hash=digest(raw),created_by=request.state.user.username,expires_at=datetime.utcnow()+timedelta(minutes=body.ttl_minutes))
    db.add(row);await db.commit();return {"id":row.id,"name":row.name,"expires_at":row.expires_at,"enrollment_token":raw}

@admin_router.post("/{collector_id}/revoke")
async def revoke_collector(collector_id:uuid.UUID,request:Request,db:AsyncSession=Depends(get_db)):
    if request.state.user.role!="admin":raise HTTPException(403,"Требуется администратор")
    row=await db.get(Collector,collector_id)
    if not row:raise HTTPException(404,"Коллектор не найден")
    row.is_active=False;row.revoked_at=datetime.utcnow();await db.commit();return {"revoked":True}

@agent_router.post("/enroll",status_code=201)
async def enroll(body:EnrollRequest,request:Request,db:AsyncSession=Depends(get_db)):
    enrollment=await db.scalar(select(CollectorEnrollment).where(CollectorEnrollment.token_hash==digest(body.enrollment_token)).with_for_update());now=datetime.utcnow()
    if not enrollment or enrollment.used_at or enrollment.expires_at<=now:raise HTTPException(401,"Токен регистрации недействителен или истёк")
    existing=await db.scalar(select(Collector).where(Collector.name==enrollment.name))
    if existing and existing.is_active:raise HTTPException(409,"Коллектор уже зарегистрирован")
    raw="xeno_collector_"+secrets.token_urlsafe(48);capabilities=sorted({x.strip().lower() for x in body.capabilities if x.strip() and len(x)<=50})
    row=existing or Collector(name=enrollment.name)
    row.site_id=enrollment.site_id;row.token_hash=digest(raw);row.version=body.version;row.capabilities=capabilities
    row.source_ip=source_ip(request);row.last_seen_at=now;row.enrolled_at=now;row.is_active=True;row.revoked_at=None
    enrollment.used_at=now;db.add(row);await db.commit();await db.refresh(row);return {"collector_id":row.id,"collector_token":raw,"name":row.name}

@agent_router.post("/heartbeat")
async def heartbeat(collector:Collector=Depends(collector_auth),db:AsyncSession=Depends(get_db)):
    await db.commit();return {"collector_id":collector.id,"server_time":datetime.utcnow(),"status":"ok"}

@agent_router.post("/submit",status_code=202)
async def submit(body:Submission,collector:Collector=Depends(collector_auth),db:AsyncSession=Depends(get_db)):
    if not body.assets and not body.findings:raise HTTPException(422,"Пустая отправка")
    addresses={x.ip for x in body.assets}|{x.target_ip for x in body.findings};forbidden=sorted(x for x in addresses if not address_allowed(x))
    if forbidden:raise HTTPException(422,f"Адреса вне разрешённых областей: {', '.join(forbidden[:5])}")
    now=datetime.utcnow();job=ScanJob(target=f"collector:{collector.name}",scan_type=ScanTypeEnum.discovery,status=ScanStatusEnum.completed,started_at=now,completed_at=now,progress=100,phase="collector_ingested",config={"collector_id":str(collector.id),"collector_version":collector.version})
    db.add(job);await db.flush();assets={}
    for item in body.assets:
        asset,_=await resolve_asset(db,ip=item.ip,hostname=item.hostname,mac=item.mac,source=f"collector:{collector.name}",scan_id=job.id,payload=item.model_dump());assets[item.ip]=asset
        for service in item.services:
            row=await db.scalar(select(NetworkService).where(NetworkService.asset_id==asset.id,NetworkService.protocol==service.protocol,NetworkService.port==service.port))
            if row is None:row=NetworkService(asset_id=asset.id,protocol=service.protocol,port=service.port);db.add(row)
            row.service=service.service;row.product=service.product;row.version=service.version;row.last_seen=now
    await db.flush();count=0
    for item in body.findings:
        asset=assets.get(item.target_ip) or await db.scalar(select(Asset).where(Asset.ip_address==item.target_ip))
        if not asset:raise HTTPException(422,f"Для находки не найден актив {item.target_ip}")
        finding=Finding(scan_id=job.id,asset_id=asset.id,title=item.title,description=item.description,severity=item.severity,scanner_engine=f"collector/{item.engine}",scanner_confidence=item.confidence,cve_ids=[x.upper() for x in item.cve_ids],cvss_score=item.cvss_score,evidence=item.evidence,remediation=item.remediation)
        await enrich_finding(finding,db);finding.risk_score=calculate_risk(finding,asset);await ingest_finding(db,finding,scan_id=job.id,target=item.target_ip);count+=1
    job.findings_count=count;job.coverage_json={"source":"collector","assets":len(body.assets),"findings":count};await db.commit()
    return {"scan_id":job.id,"assets":len(body.assets),"findings":count}
