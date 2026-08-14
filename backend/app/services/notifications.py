import asyncio
import hashlib
import hmac
import ipaddress
import json
import smtplib
import socket
import ssl
from datetime import datetime, timedelta
from email.message import EmailMessage
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models.notification import NotificationChannel, NotificationDelivery, NotificationRule
from app.services.secret_store import decrypt_secret

SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def rule_matches(rule: NotificationRule, event_type: str, severity: str, payload: dict) -> bool:
    if not rule.enabled or (rule.event_types and event_type not in rule.event_types):
        return False
    if SEVERITY.get(severity, 0) < SEVERITY.get(rule.minimum_severity, 3):
        return False
    return all(payload.get(key) == value for key, value in (rule.filter_json or {}).items())


def dedup_key(rule_id, event_type: str, payload: dict, cooldown_seconds: int, now: datetime | None = None) -> str:
    now = now or datetime.utcnow()
    bucket = int(now.timestamp()) // max(cooldown_seconds, 1)
    identity = payload.get("dedup_key") or payload.get("finding_id") or payload.get("asset_id") or payload.get("scan_id") or payload.get("title") or "event"
    return hashlib.sha256(f"{rule_id}:{event_type}:{identity}:{bucket}".encode()).hexdigest()


async def enqueue_event(db: AsyncSession, event_type: str, severity: str, payload: dict) -> int:
    rules = (await db.execute(select(NotificationRule, NotificationChannel).join(NotificationChannel).where(NotificationChannel.enabled.is_(True), NotificationRule.enabled.is_(True)))).all()
    queued = 0
    for rule, channel in rules:
        if not rule_matches(rule, event_type, severity, payload):
            continue
        key = dedup_key(rule.id, event_type, payload, rule.cooldown_seconds)
        exists = await db.scalar(select(NotificationDelivery.id).where(NotificationDelivery.rule_id == rule.id, NotificationDelivery.dedup_key == key))
        if exists:
            continue
        db.add(NotificationDelivery(channel_id=channel.id, rule_id=rule.id, event_type=event_type, severity=severity, dedup_key=key, payload_json=payload))
        queued += 1
    await db.flush()
    return queued


async def validate_webhook_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Webhook URL must be an http(s) URL without embedded credentials")
    infos = await asyncio.to_thread(socket.getaddrinfo, parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    for info in infos:
        address = ipaddress.ip_address(info[4][0])
        unsafe = address.is_private or address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified or address.is_reserved
        if unsafe and not settings.NOTIFICATION_ALLOW_PRIVATE_WEBHOOKS:
            raise ValueError("Webhook resolves to a non-public address")


def webhook_signature(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


async def _send_webhook(channel: NotificationChannel, payload: dict) -> int:
    url = channel.config_json.get("url", "")
    await validate_webhook_url(url)
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    secret = decrypt_secret(channel.secret_ciphertext) if channel.secret_ciphertext else ""
    headers = {"content-type": "application/json", "user-agent": "XENO-Security/1.0"}
    if secret:
        headers["x-xeno-signature"] = webhook_signature(secret, body)
    async with httpx.AsyncClient(timeout=10, follow_redirects=False, verify=channel.config_json.get("verify_tls", True)) as client:
        response = await client.post(url, content=body, headers=headers)
        response.raise_for_status()
        return response.status_code


def _smtp_send(config: dict, secret: str, payload: dict) -> int:
    message = EmailMessage()
    message["From"] = config["from_address"]
    message["To"] = config["to_address"]
    message["Subject"] = f"[XENO][{payload.get('severity','info').upper()}] {payload.get('title', payload.get('event_type', 'Security event'))}"
    message.set_content(json.dumps(payload, ensure_ascii=False, indent=2))
    context = ssl.create_default_context()
    if config.get("implicit_tls"):
        client = smtplib.SMTP_SSL(config["host"], int(config.get("port", 465)), timeout=10, context=context)
    else:
        client = smtplib.SMTP(config["host"], int(config.get("port", 587)), timeout=10)
        if config.get("starttls", True): client.starttls(context=context)
    try:
        if config.get("username"): client.login(config["username"], secret)
        client.send_message(message)
    finally:
        client.quit()
    return 250


async def deliver_one(db: AsyncSession, delivery: NotificationDelivery, channel: NotificationChannel) -> None:
    delivery.status = "sending"; delivery.attempts += 1
    payload = {"event_type": delivery.event_type, "severity": delivery.severity, **(delivery.payload_json or {})}
    try:
        if channel.channel_type == "webhook": delivery.response_status = await _send_webhook(channel, payload)
        elif channel.channel_type == "email": delivery.response_status = await asyncio.to_thread(_smtp_send, channel.config_json, decrypt_secret(channel.secret_ciphertext or ""), payload)
        else: raise ValueError("Unsupported notification channel")
        delivery.status = "sent"; delivery.sent_at = datetime.utcnow(); delivery.error = None
    except Exception as exc:
        delivery.error = str(exc)[:2000]
        if delivery.attempts >= settings.NOTIFICATION_MAX_ATTEMPTS: delivery.status = "failed"
        else:
            delivery.status = "pending"
            delivery.next_attempt_at = datetime.utcnow() + timedelta(seconds=min(3600, 30 * (2 ** (delivery.attempts - 1))))
    await db.commit()


async def process_pending(db: AsyncSession, limit: int = 20) -> int:
    rows = (await db.execute(select(NotificationDelivery, NotificationChannel).join(NotificationChannel).where(NotificationDelivery.status == "pending", NotificationDelivery.next_attempt_at <= datetime.utcnow(), NotificationChannel.enabled.is_(True)).order_by(NotificationDelivery.created_at).limit(limit))).all()
    for delivery, channel in rows: await deliver_one(db, delivery, channel)
    return len(rows)
