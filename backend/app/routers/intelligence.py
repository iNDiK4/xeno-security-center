import uuid
import asyncio
from datetime import datetime
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.cve_cache import CVEDetail
from app.models.finding import Finding
from app.models.vulnerability_definition import VulnerabilityDefinition, FindingVulnerabilityDefinition
from app.services.bdu_import import parse_bdu_export
from app.services.cve_enrichment import _fetch_cve_detail, fetch_kev_index
from app.config import settings

router = APIRouter(prefix="/api/intelligence", tags=["vulnerability-intelligence"])

def definition_item(v: VulnerabilityDefinition, affected: int = 0):
    return {"id":v.id,"key":v.key,"kind":v.kind,"title":v.title,"description":v.description,
            "remediation":v.remediation,"severity":v.severity,"cvss_score":v.cvss_score,"source":v.source,
            "references":v.references,"source_metadata":v.source_metadata,"affected_findings":affected,
            "created_at":v.created_at,"updated_at":v.updated_at}

@router.get("/definitions")
async def list_definitions(search:str|None=None, kind:str|None=None, page:int=Query(1,ge=1),
                           page_size:int=Query(50,ge=1,le=200), db:AsyncSession=Depends(get_db)):
    affected=func.count(FindingVulnerabilityDefinition.id)
    q=select(VulnerabilityDefinition,affected).outerjoin(FindingVulnerabilityDefinition).group_by(VulnerabilityDefinition.id)
    count=select(func.count(VulnerabilityDefinition.id))
    if search:
        term=f"%{search}%";predicate=VulnerabilityDefinition.key.ilike(term)|VulnerabilityDefinition.title.ilike(term)
        q=q.where(predicate);count=count.where(predicate)
    if kind:q=q.where(VulnerabilityDefinition.kind==kind);count=count.where(VulnerabilityDefinition.kind==kind)
    rows=(await db.execute(q.order_by(affected.desc(),VulnerabilityDefinition.updated_at.desc()).offset((page-1)*page_size).limit(page_size))).all()
    return {"items":[definition_item(v,n) for v,n in rows],"total":await db.scalar(count) or 0,"page":page,"page_size":page_size}

@router.get("/definitions/{definition_id}")
async def get_definition(definition_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    row=await db.get(VulnerabilityDefinition,definition_id)
    if not row:raise HTTPException(404,"Определение уязвимости не найдено")
    findings=(await db.execute(select(Finding).join(FindingVulnerabilityDefinition,FindingVulnerabilityDefinition.finding_id==Finding.id).where(FindingVulnerabilityDefinition.definition_id==definition_id).order_by(Finding.risk_score.desc()))).scalars().all()
    result=definition_item(row,len(findings));result["findings"]=[{"id":x.id,"title":x.title,"severity":x.severity.value,"status":x.status.value,"risk_score":x.risk_score,"asset_id":x.asset_id} for x in findings];return result

def item(v: CVEDetail):
    return {"cve_id":v.cve_id,"cvss_score":v.cvss_score,"cvss_vector":v.cvss_vector,"cvss_version":v.cvss_version,"epss_score":v.epss_score,"epss_percentile":v.epss_percentile,"kev_active":v.kev_active,"kev_due_date":v.kev_due_date,"kev_required_action":v.kev_required_action,"known_ransomware_use":v.known_ransomware_use,"bdu_id":v.bdu_id,"bdu_description":v.bdu_description,"bdu_remediation":v.bdu_remediation,"description":v.description,"fetched_at":v.fetched_at}

@router.get("")
async def list_intelligence(search: str | None=None, page:int=Query(1,ge=1), page_size:int=Query(50,ge=1,le=200), db:AsyncSession=Depends(get_db)):
    q=select(CVEDetail); count=select(func.count(CVEDetail.id))
    if search: q=q.where(CVEDetail.cve_id.ilike(f"%{search}%")); count=count.where(CVEDetail.cve_id.ilike(f"%{search}%"))
    rows=(await db.scalars(q.order_by(CVEDetail.kev_active.desc(),CVEDetail.cvss_score.desc()).offset((page-1)*page_size).limit(page_size))).all()
    return {"items":[item(v) for v in rows],"total":await db.scalar(count) or 0,"page":page,"page_size":page_size}

@router.get("/status")
async def status(db:AsyncSession=Depends(get_db)):
    total=await db.scalar(select(func.count(CVEDetail.id))) or 0
    return {"definitions":total,"cvss_v4":await db.scalar(select(func.count(CVEDetail.id)).where(CVEDetail.cvss_version=="4.0")) or 0,"with_epss":await db.scalar(select(func.count(CVEDetail.id)).where(CVEDetail.epss_score>0)) or 0,"kev":await db.scalar(select(func.count(CVEDetail.id)).where(CVEDetail.kev_active.is_(True))) or 0,"bdu":await db.scalar(select(func.count(CVEDetail.id)).where(CVEDetail.bdu_id.is_not(None))) or 0,"last_refresh":await db.scalar(select(func.max(CVEDetail.fetched_at)))}

@router.post("/refresh")
async def refresh(limit:int=Query(50,ge=1,le=200), db:AsyncSession=Depends(get_db)):
    arrays=(await db.scalars(select(Finding.cve_ids).where(Finding.cve_ids.is_not(None)).limit(500))).all()
    permitted = min(limit, 50 if settings.NVD_API_KEY else 5)
    cves=sorted({cve.upper() for values in arrays for cve in (values or [])})[:permitted]
    kev_index=await fetch_kev_index()
    updated=0
    for cve in cves:
        detail=await _fetch_cve_detail(cve, kev_index)
        if not detail: continue
        current=await db.scalar(select(CVEDetail).where(CVEDetail.cve_id==cve))
        if current:
            for name in ("cvss_score","cvss_vector","cvss_version","epss_score","epss_percentile","kev_active","kev_date_added","kev_due_date","kev_required_action","known_ransomware_use","description","published_at","modified_at","references","source_metadata","fetched_at"): setattr(current,name,getattr(detail,name))
        else: db.add(detail)
        updated+=1
        if not settings.NVD_API_KEY and cve != cves[-1]: await asyncio.sleep(6.1)
    await db.commit(); return {"updated":updated,"requested":len(cves),"rate_limit_cap":permitted}

@router.post("/bdu/import")
async def import_bdu(file:UploadFile=File(...), db:AsyncSession=Depends(get_db)):
    if not file.filename or not file.filename.lower().endswith((".csv",".xlsx")): raise HTTPException(415,"Поддерживаются официальные выгрузки CSV и XLSX")
    data=await file.read(25*1024*1024+1)
    if len(data)>25*1024*1024: raise HTTPException(413,"Файл превышает 25 МБ")
    try: rows=parse_bdu_export(data,file.filename)
    except Exception as exc: raise HTTPException(422,f"Не удалось разобрать выгрузку: {exc}")
    for row in rows:
        detail=await db.scalar(select(CVEDetail).where(CVEDetail.cve_id==row["cve_id"]))
        if not detail: detail=CVEDetail(cve_id=row["cve_id"]); db.add(detail)
        detail.bdu_id=row["bdu_id"]; detail.bdu_description=row["description"]; detail.bdu_remediation=row["remediation"]; detail.bdu_fetched_at=row["fetched_at"]; detail.bdu_source_url="https://bdu.fstec.ru/"
    await db.commit(); return {"imported":len(rows),"source":"official-operator-upload"}
