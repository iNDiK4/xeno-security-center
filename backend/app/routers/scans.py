import ipaddress
import uuid
import socket

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, func, update, delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.scan import ScanJob, ScanTypeEnum, ScanStatusEnum, ScanEngineRun
from app.models.finding import Finding
from app.schemas.scan import ScanCreate, ScanResponse, ScanListResponse
from app.config import settings
from app.models.external_scope import ExternalScope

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

    job = ScanJob(target=body.target, scan_type=body.scan_type, config=body.config)
    db.add(job)
    await db.commit()
    await db.refresh(job)

    # Enqueue scan worker
    from app.workers.scan_worker import run_scan_task
    run_scan_task.send(str(job.id))

    return job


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
    await db.execute(delete(Finding).where(Finding.scan_id == scan_id))
    await db.delete(job)
    await db.commit()
