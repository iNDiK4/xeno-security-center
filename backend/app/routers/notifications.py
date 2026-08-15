import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models.notification import NotificationChannel, NotificationDelivery, NotificationRule
from app.services.notifications import deliver_one, enqueue_event, validate_telegram_channel, validate_webhook_url
from app.services.secret_store import encrypt_secret

router = APIRouter(prefix="/api/notifications", tags=["Уведомления"])


class ChannelCreate(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    channel_type: Literal["webhook", "email", "telegram"]
    enabled: bool = True
    config: dict
    secret: str | None = Field(default=None, max_length=20000)

    @model_validator(mode="after")
    def validate_config(self):
        required = ({"url"} if self.channel_type == "webhook" else
                    {"chat_id"} if self.channel_type == "telegram" else
                    {"host", "from_address", "to_address"})
        if not required.issubset(self.config): raise ValueError(f"Missing config fields: {', '.join(sorted(required - self.config.keys()))}")
        if self.channel_type == "telegram":
            validate_telegram_channel(self.config, self.secret)
        return self


class RuleCreate(BaseModel):
    channel_id: uuid.UUID
    name: str = Field(min_length=2, max_length=150)
    enabled: bool = True
    event_types: list[str] = Field(default_factory=list, max_length=30)
    minimum_severity: Literal["info", "low", "medium", "high", "critical"] = "high"
    filter: dict = Field(default_factory=dict)
    cooldown_seconds: int = Field(default=300, ge=1, le=86400)


def channel_view(row):
    return {"id": row.id, "name": row.name, "channel_type": row.channel_type, "enabled": row.enabled, "config": row.config_json, "has_secret": bool(row.secret_ciphertext), "created_at": row.created_at, "updated_at": row.updated_at}


@router.get("/overview")
async def overview(db: AsyncSession = Depends(get_db)):
    counts = dict((await db.execute(select(NotificationDelivery.status, func.count()).group_by(NotificationDelivery.status))).all())
    return {"channels": await db.scalar(select(func.count()).select_from(NotificationChannel)), "rules": await db.scalar(select(func.count()).select_from(NotificationRule)), "deliveries": counts}


@router.get("/channels")
async def list_channels(db: AsyncSession = Depends(get_db)):
    return [channel_view(x) for x in (await db.execute(select(NotificationChannel).order_by(NotificationChannel.name))).scalars()]


@router.post("/channels", status_code=201)
async def create_channel(body: ChannelCreate, db: AsyncSession = Depends(get_db)):
    if body.channel_type == "webhook":
        try: await validate_webhook_url(body.config["url"])
        except (ValueError, OSError) as exc: raise HTTPException(400, str(exc))
    cipher = encrypt_secret(body.secret) if body.secret else None
    row = NotificationChannel(name=body.name, channel_type=body.channel_type, enabled=body.enabled, config_json=body.config, secret_ciphertext=cipher)
    db.add(row); await db.commit(); await db.refresh(row)
    return channel_view(row)


@router.delete("/channels/{channel_id}", status_code=204)
async def delete_channel(channel_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    row = await db.get(NotificationChannel, channel_id)
    if not row: raise HTTPException(404, "Канал не найден")
    await db.delete(row); await db.commit()


@router.get("/rules")
async def list_rules(db: AsyncSession = Depends(get_db)):
    return (await db.execute(select(NotificationRule).order_by(NotificationRule.name))).scalars().all()


@router.post("/rules", status_code=201)
async def create_rule(body: RuleCreate, db: AsyncSession = Depends(get_db)):
    if not await db.get(NotificationChannel, body.channel_id): raise HTTPException(404, "Канал не найден")
    row = NotificationRule(channel_id=body.channel_id, name=body.name, enabled=body.enabled, event_types=body.event_types, minimum_severity=body.minimum_severity, filter_json=body.filter, cooldown_seconds=body.cooldown_seconds)
    db.add(row); await db.commit(); await db.refresh(row); return row


@router.delete("/rules/{rule_id}", status_code=204)
async def delete_rule(rule_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    row = await db.get(NotificationRule, rule_id)
    if not row: raise HTTPException(404, "Правило не найдено")
    await db.delete(row); await db.commit()


@router.get("/deliveries")
async def deliveries(status: str | None = None, limit: int = 100, db: AsyncSession = Depends(get_db)):
    query = select(NotificationDelivery).order_by(NotificationDelivery.created_at.desc()).limit(min(limit, 500))
    if status: query = query.where(NotificationDelivery.status == status)
    return (await db.execute(query)).scalars().all()


@router.post("/channels/{channel_id}/test")
async def test_channel(channel_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    channel = await db.get(NotificationChannel, channel_id)
    if not channel: raise HTTPException(404, "Канал не найден")
    delivery = NotificationDelivery(channel_id=channel.id, event_type="test", severity="info", dedup_key=uuid.uuid4().hex, payload_json={"title": "Проверка канала XENO", "created_at": datetime.utcnow().isoformat()})
    db.add(delivery); await db.commit(); await db.refresh(delivery); await deliver_one(db, delivery, channel)
    return {"id": delivery.id, "status": delivery.status, "error": delivery.error}


@router.post("/deliveries/{delivery_id}/retry")
async def retry(delivery_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    row = await db.get(NotificationDelivery, delivery_id)
    if not row: raise HTTPException(404, "Доставка не найдена")
    row.status = "pending"; row.next_attempt_at = datetime.utcnow(); row.error = None; await db.commit()
    return {"status": "pending"}
