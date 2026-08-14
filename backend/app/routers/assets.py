import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, func, delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.asset import Asset
from app.models.finding import Finding
from app.schemas.asset import AssetResponse, AssetListResponse

router = APIRouter(prefix="/api/assets", tags=["Активы"])


@router.get("", response_model=AssetListResponse)
async def list_assets(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    query = select(Asset).order_by(Asset.last_seen.desc())
    count_q = select(func.count(Asset.id))

    if search:
        pattern = f"%{search}%"
        query = query.where((Asset.hostname.ilike(pattern)) | (Asset.ip_address.ilike(pattern)))
        count_q = count_q.where((Asset.hostname.ilike(pattern)) | (Asset.ip_address.ilike(pattern)))

    total = (await db.execute(count_q)).scalar() or 0
    items = (await db.execute(query.offset((page - 1) * page_size).limit(page_size))).scalars().all()

    return AssetListResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/{asset_id}", response_model=AssetResponse)
async def get_asset(asset_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    asset = (await db.execute(select(Asset).where(Asset.id == asset_id))).scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Актив не найден")
    return asset


@router.delete("/{asset_id}", status_code=204)
async def delete_asset(asset_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    asset = (await db.execute(select(Asset).where(Asset.id == asset_id))).scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Актив не найден")
    await db.delete(asset)
    await db.commit()
