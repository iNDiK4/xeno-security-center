"""Conservative multi-signal asset identity resolution."""
from datetime import datetime
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.asset import Asset, AssetIdentity, AssetObservation


def _signals(ip: str | None, hostname: str | None, mac: str | None):
    values = []
    if mac: values.append(("mac", mac.lower(), 0.98))
    if hostname: values.append(("hostname", hostname.lower().rstrip("."), 0.75))
    if ip: values.append(("ip", ip, 0.60))
    return values


async def resolve_asset(db: AsyncSession, *, ip: str | None, hostname: str = "", mac: str | None = None,
                        source: str = "unknown", scan_id=None, payload: dict | None = None) -> tuple[Asset, bool]:
    signals = _signals(ip, hostname, mac)
    matches: dict = {}
    for kind, value, weight in signals:
        identity = (await db.execute(select(AssetIdentity).where(
            AssetIdentity.kind == kind, AssetIdentity.value == value))).scalar_one_or_none()
        if identity:
            matches[identity.asset_id] = matches.get(identity.asset_id, 0.0) + weight

    # MAC is decisive. Without MAC require two weaker agreeing signals; otherwise
    # fall back to the legacy IP match without merging two existing assets.
    asset = None
    if matches:
        best_id, score = max(matches.items(), key=lambda item: item[1])
        if score >= 0.98 or len(signals) > 1 and score >= 1.25:
            asset = (await db.execute(select(Asset).where(Asset.id == best_id))).scalar_one_or_none()
    if asset is None and ip:
        asset = (await db.execute(select(Asset).where(Asset.ip_address == ip))).scalar_one_or_none()

    created = asset is None
    if created:
        asset = Asset(ip_address=ip or "unknown", hostname=hostname or "", mac_address=mac,
                      identity_confidence=max((x[2] for x in signals), default=0.3))
        db.add(asset); await db.flush()
    else:
        if ip: asset.ip_address = ip
        if hostname: asset.hostname = hostname
        if mac: asset.mac_address = mac
        asset.last_seen = datetime.utcnow()

    for kind, value, confidence in signals:
        row = (await db.execute(select(AssetIdentity).where(
            AssetIdentity.kind == kind, AssetIdentity.value == value))).scalar_one_or_none()
        if row is None:
            db.add(AssetIdentity(asset_id=asset.id, kind=kind, value=value, source=source, confidence=confidence))
        elif row.asset_id == asset.id:
            row.last_seen = datetime.utcnow(); row.confidence = max(row.confidence, confidence)
    db.add(AssetObservation(asset_id=asset.id, source=source, scan_id=scan_id, payload=payload))
    return asset, created
