import ipaddress
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, func, update, delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.scan import ScanJob, ScanTypeEnum, ScanStatusEnum
from app.models.finding import Finding
from app.schemas.scan import ScanCreate, ScanResponse, ScanListResponse
from app.config import settings

router = APIRouter(prefix="/api/scans", tags=["Сканирование"])


def _is_target_allowed(target: str) -> bool:
    """Check if target falls within allowed CIDR ranges."""
    try:
        addr = ipaddress.ip_address(target.split("/")[0])
    except ValueError:
        # Domain name — allow for web_scan
        return True
    for cidr in settings.ALLOWED_CIDRS:
        if addr in ipaddress.ip_network(cidr, strict=False):
            return True
    return False


@router.post("", response_model=ScanResponse, status_code=201)
async def create_scan(body: ScanCreate, db: AsyncSession = Depends(get_db)):
    if not _is_target_allowed(body.target):
        raise HTTPException(status_code=403, detail="Цель вне разрешённого диапазона CIDR")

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
