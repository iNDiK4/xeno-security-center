"""Conservative multi-signal asset identity resolution and topology tracking."""
import ipaddress
from datetime import datetime
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.asset import (Asset, AssetIdentity, AssetObservation, AssetInterface,
                              AssetAddress, ExposureChange, AssetMergeSuggestion)
from app.services.notifications import enqueue_event


def _signals(ip: str | None, hostname: str | None, mac: str | None):
    values = []
    if mac: values.append(("mac", mac.lower(), 0.98))
    if hostname: values.append(("hostname", hostname.lower().rstrip("."), 0.75))
    if ip: values.append(("ip", ip, 0.60))
    return values

def confident_match(matches: dict, signal_count: int):
    if not matches:return None
    best_id,score=max(matches.items(),key=lambda item:item[1])
    return best_id if score>=0.98 or signal_count>1 and score>=1.25 else None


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
    best_id=confident_match(matches,len(signals))
    if best_id is not None:
        asset = (await db.execute(select(Asset).where(Asset.id == best_id))).scalar_one_or_none()
    if asset is None and ip:
        asset = (await db.execute(select(Asset).where(Asset.ip_address == ip))).scalar_one_or_none()

    created = asset is None
    if created:
        asset = Asset(ip_address=ip or "unknown", hostname=hostname or "", mac_address=mac,
                      identity_confidence=max((x[2] for x in signals), default=0.3))
        db.add(asset); await db.flush()
        db.add(ExposureChange(asset_id=asset.id, change_type="asset_discovered", severity="medium",
                              field="asset", new_value=hostname or ip or "unknown", source=source,
                              scan_id=scan_id, details={"ip": ip, "hostname": hostname, "mac": mac}))
        await enqueue_event(db, "exposure.asset_discovered", "medium", {
            "asset_id": str(asset.id), "scan_id": str(scan_id) if scan_id else None,
            "title": f"Обнаружен новый актив: {hostname or ip or 'unknown'}", "ip": ip, "hostname": hostname,
        })
    else:
        if asset.lifecycle_status=="missing":
            asset.lifecycle_status="active"
            db.add(ExposureChange(asset_id=asset.id,change_type="asset_reappeared",severity="medium",field="lifecycle_status",old_value="missing",new_value="active",source=source,scan_id=scan_id))
        if ip and asset.ip_address != ip:
            db.add(ExposureChange(asset_id=asset.id, change_type="address_changed", severity="medium",
                                  field="ip_address", old_value=asset.ip_address, new_value=ip,
                                  source=source, scan_id=scan_id))
            asset.ip_address = ip
        if hostname and asset.hostname != hostname:
            db.add(ExposureChange(asset_id=asset.id, change_type="identity_changed", severity="info",
                                  field="hostname", old_value=asset.hostname, new_value=hostname,
                                  source=source, scan_id=scan_id))
            asset.hostname = hostname
        if mac and asset.mac_address != mac:
            db.add(ExposureChange(asset_id=asset.id, change_type="interface_changed", severity="medium",
                                  field="mac_address", old_value=asset.mac_address, new_value=mac,
                                  source=source, scan_id=scan_id))
            asset.mac_address = mac
        asset.last_seen = datetime.utcnow()
    asset.last_observation_at = datetime.utcnow()

    # Ambiguous multi-asset signals are never auto-merged. Preserve them as an
    # operator-reviewable suggestion instead of silently collapsing inventory.
    for candidate_id, score in matches.items():
        if candidate_id == asset.id:
            continue
        source_id, target_id = sorted((asset.id, candidate_id), key=str)
        existing = await db.scalar(select(AssetMergeSuggestion.id).where(
            AssetMergeSuggestion.source_asset_id == source_id,
            AssetMergeSuggestion.target_asset_id == target_id,
            AssetMergeSuggestion.status == "pending",
        ))
        if not existing:
            db.add(AssetMergeSuggestion(source_asset_id=source_id, target_asset_id=target_id,
                confidence=min(score / 1.25, .97), reasons=[f"{kind}:{value}" for kind,value,_ in signals]))

    interface = (await db.execute(select(AssetInterface).where(
        AssetInterface.asset_id == asset.id, AssetInterface.name == "primary"))).scalar_one_or_none()
    if interface is None:
        interface = AssetInterface(asset_id=asset.id, name="primary", mac_address=mac)
        db.add(interface); await db.flush()
    elif mac:
        interface.mac_address = mac
    interface.last_seen = datetime.utcnow()
    if ip:
        address_type = "ipv6" if ":" in ip else "ipv4"
        address = (await db.execute(select(AssetAddress).where(
            AssetAddress.address == ip, AssetAddress.address_type == address_type))).scalar_one_or_none()
        if address is None:
            try: public = not ipaddress.ip_address(ip).is_private
            except ValueError: public = False
            address = AssetAddress(asset_id=asset.id, interface_id=interface.id, address=ip,
                                   address_type=address_type, is_primary=True, is_public=public, source=source)
            db.add(address)
            if not created:
                db.add(ExposureChange(asset_id=asset.id, change_type="address_added",
                                      severity="high" if public else "info", field="address",
                                      new_value=ip, source=source, scan_id=scan_id,
                                      details={"public": public, "address_type": address_type}))
                await enqueue_event(db, "exposure.address_added", "high" if public else "info", {
                    "asset_id": str(asset.id), "scan_id": str(scan_id) if scan_id else None,
                    "title": f"У актива появился {'публичный' if public else 'новый'} адрес {ip}",
                    "address": ip, "public": public,
                })
        elif address.asset_id == asset.id:
            address.last_seen = datetime.utcnow(); address.interface_id = interface.id

    for kind, value, confidence in signals:
        row = (await db.execute(select(AssetIdentity).where(
            AssetIdentity.kind == kind, AssetIdentity.value == value))).scalar_one_or_none()
        if row is None:
            db.add(AssetIdentity(asset_id=asset.id, kind=kind, value=value, source=source, confidence=confidence))
        elif row.asset_id == asset.id:
            row.last_seen = datetime.utcnow(); row.confidence = max(row.confidence, confidence)
    db.add(AssetObservation(asset_id=asset.id, source=source, scan_id=scan_id, payload=payload))
    return asset, created
