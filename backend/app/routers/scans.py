import ipaddress
import uuid
import socket

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from sqlalchemy import select, func, update, delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.scan import ScanJob, ScanTypeEnum, ScanStatusEnum, ScanEngineRun, ScanPolicy, ScanArtifact, ScanCoverage
from app.models.finding import Finding
from app.schemas.scan import ScanCreate, ScanResponse, ScanListResponse
from app.config import settings
from app.models.external_scope import ExternalScope
from app.services.scan_artifacts import verified_artifact_path, remove_artifact_files

router = APIRouter(prefix="/api/scans", tags=["Сканирование"])


def _is_private_target_allowed(target: str) -> bool:
    """Require the complete IP/network target to fit an allowed CIDR."""
    try:
        requested = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False
    for cidr in settings.ALLOWED_CIDRS:
        allowed=ipaddress.ip_network(cidr, strict=False)
        if requested.subnet_of(allowed):
            return True
    return False

async def _is_target_allowed(target:str,db:AsyncSession)->bool:
    if _is_private_target_allowed(target):return True
    scope=(await db.execute(select(ExternalScope).where(ExternalScope.target==target,ExternalScope.ownership_confirmed.is_(True),ExternalScope.enabled.is_(True)))).scalar_one_or_none()
    if scope and settings.EXTERNAL_SCAN_ENABLED:return True
    try:
        addresses={r[4][0] for r in socket.getaddrinfo(target,None)}
        return bool(addresses) and all(_is_private_target_allowed(ip) for ip in addresses)
    except socket.gaierror:return False


@router.post("", response_model=ScanResponse, status_code=201)
async def create_scan(body: ScanCreate, db: AsyncSession = Depends(get_db)):
    if not await _is_target_allowed(body.target,db):
        raise HTTPException(status_code=403, detail="Цель не входит во внутренние сети или подтверждённый внешний контур")

    policy=None
    if body.policy_id:
        policy=(await db.execute(select(ScanPolicy).where(ScanPolicy.id==body.policy_id,ScanPolicy.enabled.is_(True)))).scalar_one_or_none()
        if not policy:raise HTTPException(400,"Политика сканирования не найдена или отключена")
        if policy.scan_type!=body.scan_type:raise HTTPException(400,"Тип задачи не соответствует выбранной политике")
    job = ScanJob(target=body.target, scan_type=body.scan_type, config=body.config,policy_id=body.policy_id)
    db.add(job)
    await db.commit()
    await db.refresh(job)

    # Enqueue scan worker
    from app.workers.scan_worker import run_scan_task
    run_scan_task.send(str(job.id))

    return job

@router.get("/policies/catalog")
async def list_policies(db:AsyncSession=Depends(get_db)):
    rows=(await db.execute(select(ScanPolicy).where(ScanPolicy.enabled.is_(True)).order_by(ScanPolicy.name))).scalars().all()
    return [{"id":str(x.id),"slug":x.slug,"name":x.name,"description":x.description,"scan_type":x.scan_type.value,"engines":x.engines,"engine_config":x.engine_config or {},"timeout_seconds":x.timeout_seconds,"built_in":x.built_in} for x in rows]

@router.get("/{scan_id}/execution")
async def scan_execution(scan_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    job=(await db.execute(select(ScanJob).where(ScanJob.id==scan_id))).scalar_one_or_none()
    if not job:raise HTTPException(404,"Скан не найден")
    runs=(await db.execute(select(ScanEngineRun).where(ScanEngineRun.scan_id==scan_id).order_by(ScanEngineRun.started_at))).scalars().all()
    coverage=(await db.execute(select(ScanCoverage).where(ScanCoverage.scan_id==scan_id).order_by(ScanCoverage.engine))).scalars().all()
    artifacts=(await db.execute(select(ScanArtifact).where(ScanArtifact.scan_id==scan_id).order_by(ScanArtifact.created_at))).scalars().all()
    return {"policy_id":str(job.policy_id) if job.policy_id else None,"coverage":job.coverage_json or {},
      "engines":[{"id":str(x.id),"engine":x.engine,"status":x.status,"progress":x.progress,"findings":x.findings_count,"error":x.error_message,"started_at":x.started_at,"completed_at":x.completed_at,"metadata":x.metadata_json or {}} for x in runs],
      "coverage_detail":[{"engine":x.engine,"status":x.status,"attempted":x.attempted,"succeeded":x.succeeded,"discovered":x.discovered,"findings":x.findings,"limitations":x.limitations or []} for x in coverage],
      "artifacts":[{"id":str(x.id),"engine":x.engine,"kind":x.kind,"filename":x.filename,"content_type":x.content_type,"sha256":x.sha256,"size_bytes":x.size_bytes,"created_at":x.created_at,"expires_at":x.expires_at} for x in artifacts]}

@router.get("/{scan_id}/artifacts/{artifact_id}")
async def download_artifact(scan_id:uuid.UUID,artifact_id:uuid.UUID,db:AsyncSession=Depends(get_db)):
    row=(await db.execute(select(ScanArtifact).where(ScanArtifact.id==artifact_id,ScanArtifact.scan_id==scan_id))).scalar_one_or_none()
    if not row:raise HTTPException(404,"Артефакт не найден")
    try:path=verified_artifact_path(row)
    except FileNotFoundError:raise HTTPException(410,"Файл артефакта удалён по политике хранения")
    except ValueError:raise HTTPException(409,"Проверка целостности артефакта не пройдена")
    return FileResponse(path,media_type=row.content_type,filename=row.filename,headers={"X-Content-SHA256":row.sha256})


@router.get("", response_model=ScanListResponse)
async def list_scans(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: ScanStatusEnum | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(ScanJob).order_by(ScanJob.created_at.desc())
    count_q = select(func.count(ScanJob.id))

    if status:
        query = query.where(ScanJob.status == status)
        count_q = count_q.where(ScanJob.status == status)

    total = (await db.execute(count_q)).scalar() or 0
    items = (await db.execute(query.offset((page - 1) * page_size).limit(page_size))).scalars().all()

    return ScanListResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    job = (await db.execute(select(ScanJob).where(ScanJob.id == scan_id))).scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Скан не найден")
    return job


@router.post("/{scan_id}/cancel", response_model=ScanResponse)
async def cancel_scan(scan_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    job = (await db.execute(select(ScanJob).where(ScanJob.id == scan_id))).scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Скан не найден")
    if job.status not in (ScanStatusEnum.pending, ScanStatusEnum.running):
        raise HTTPException(status_code=400, detail="Можно отменить только ожидающий или выполняющийся скан")
    job.status = ScanStatusEnum.cancelled
    await db.commit()
    greenbone_run = (await db.execute(select(ScanEngineRun).where(
        ScanEngineRun.scan_id == scan_id, ScanEngineRun.engine == "greenbone",
        ScanEngineRun.status == "running"))).scalar_one_or_none()
    if greenbone_run and greenbone_run.external_id:
        import asyncio
        from app.scanners.greenbone import GreenboneScanner
        try:
            await asyncio.to_thread(GreenboneScanner()._stop, greenbone_run.external_id)
            greenbone_run.status = "cancelled"; await db.commit()
        except Exception:
            # Worker polling still observes the cancelled ScanJob and retries stop.
            pass
    await db.refresh(job)
    return job


@router.delete("/{scan_id}", status_code=204)
async def delete_scan(scan_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    job = (await db.execute(select(ScanJob).where(ScanJob.id == scan_id))).scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Скан не найден")
    artifacts=(await db.execute(select(ScanArtifact).where(ScanArtifact.scan_id==scan_id))).scalars().all()
    remove_artifact_files(list(artifacts))
    await db.execute(delete(Finding).where(Finding.scan_id == scan_id))
    await db.delete(job)
    await db.commit()
