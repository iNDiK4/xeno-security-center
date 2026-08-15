import asyncio
import ipaddress
import shutil
from pathlib import Path
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends
from sqlalchemy import select, func, text
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.asset import Asset
from app.models.service import NetworkService
from app.models.scan import ScanJob, ScanPolicy, ScanStatusEnum
from app.config import settings

router = APIRouter(prefix="/api/system", tags=["Система"])

@router.get("/health")
async def detailed_health(db:AsyncSession=Depends(get_db)):
    checks={};now=datetime.utcnow()
    try:await db.execute(text("SELECT 1"));checks["postgresql"]={"status":"ok"}
    except Exception as exc:checks["postgresql"]={"status":"error","detail":str(exc)[:160]}
    try:
        from redis.asyncio import Redis
        client=Redis.from_url(settings.REDIS_URL,socket_connect_timeout=2,socket_timeout=2);await client.ping();depth=await client.llen("dramatiq:default");await client.aclose();checks["redis"]={"status":"ok","queue_depth":depth}
    except Exception as exc:checks["redis"]={"status":"error","detail":str(exc)[:160]}
    stale=await db.scalar(select(func.count(ScanJob.id)).where(ScanJob.status==ScanStatusEnum.running,ScanJob.started_at<now-timedelta(hours=2))) or 0
    pending=await db.scalar(select(func.count(ScanJob.id)).where(ScanJob.status==ScanStatusEnum.pending)) or 0
    orphaned=await db.scalar(select(func.count(ScanJob.id)).where(ScanJob.status==ScanStatusEnum.pending,ScanJob.dispatched_at<now-timedelta(minutes=2))) or 0
    checks["scan_pipeline"]={"status":"degraded" if stale or orphaned else "ok","pending":pending,"orphaned_pending":orphaned,"stale_running":stale}
    checks["greenbone"]={"status":"ok" if settings.GREENBONE_ENABLED and Path(settings.GREENBONE_SOCKET).exists() else "disabled" if not settings.GREENBONE_ENABLED else "error","socket":settings.GREENBONE_SOCKET}
    try:
        usage=shutil.disk_usage(settings.SCAN_ARTIFACT_DIR);free_percent=round(usage.free/usage.total*100,1);checks["artifact_storage"]={"status":"ok" if free_percent>=15 else "degraded","free_bytes":usage.free,"total_bytes":usage.total,"free_percent":free_percent}
    except OSError as exc:checks["artifact_storage"]={"status":"error","detail":str(exc)[:160]}
    backup_root=Path("/backups")
    backups=sorted(
        [*backup_root.rglob("xeno-*.tar"),*backup_root.glob("*.dump")],
        key=lambda p:p.stat().st_mtime,
        reverse=True,
    ) if backup_root.exists() else []
    if backups:
        age=round((now-datetime.fromtimestamp(backups[0].stat().st_mtime)).total_seconds()/3600,1);checks["backup"]={"status":"ok" if age<=36 else "degraded","latest":backups[0].name,"age_hours":age,"size_bytes":backups[0].stat().st_size}
    else:checks["backup"]={"status":"error","detail":"Резервные копии не найдены"}
    status="error" if any(x["status"]=="error" for x in checks.values()) else "degraded" if any(x["status"]=="degraded" for x in checks.values()) else "ok"
    return {"status":status,"checked_at":now,"checks":checks}

async def tool_version(name, args):
    try:
        p = await asyncio.create_subprocess_exec(name, *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        out, _ = await asyncio.wait_for(p.communicate(), 8)
        return {"name": name, "available": p.returncode == 0, "version": out.decode(errors="replace").splitlines()[0][:120] if out else ""}
    except Exception as e: return {"name": name, "available": False, "version": str(e)[:100]}

@router.get("/engines")
async def engines():
    return await asyncio.gather(
      tool_version("nmap", ["--version"]), tool_version("nuclei", ["-version"]),
      tool_version("trivy", ["--version"]), tool_version("arp-scan", ["--version"]),
      tool_version("pd-httpx", ["-version"]), tool_version("naabu", ["-version"]),
      tool_version("syft", ["version"]), tool_version("grype", ["version"]),
    )

@router.get("/coverage")
async def coverage(cidr: str = "192.168.3.0/24", db: AsyncSession = Depends(get_db)):
    net = ipaddress.ip_network(cidr, strict=False)
    assets = (await db.execute(select(Asset))).scalars().all()
    now = datetime.utcnow()
    online = [a for a in assets if a.last_seen >= now - timedelta(minutes=30)]
    stale = [a for a in assets if a.last_seen < now - timedelta(minutes=30)]
    services = (await db.execute(select(func.count(NetworkService.id)))).scalar() or 0
    last = (await db.execute(select(ScanJob).where(ScanJob.scan_type == "discovery").order_by(ScanJob.created_at.desc()).limit(1))).scalar_one_or_none()
    return {"cidr": cidr, "address_space": max(net.num_addresses-2, 1), "known_assets": len(assets), "online": len(online), "stale": len(stale), "services": services, "coverage_percent": round(len(assets)/max(net.num_addresses-2,1)*100,1), "last_discovery": last.created_at.isoformat() if last else None, "limitations": ["Спящие и выключенные устройства не отвечают на сетевые пробы", "Wi‑Fi AP isolation может скрывать клиентов друг от друга", "Для пакетов, процессов и обновлений нужен endpoint-агент или SSH/WinRM credentialed scan"]}

@router.get("/services")
async def services(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(NetworkService, Asset).join(Asset, Asset.id == NetworkService.asset_id).order_by(NetworkService.last_seen.desc()))).all()
    return [{"id": str(s.id), "asset_id": str(a.id), "host": a.hostname or a.ip_address, "ip": a.ip_address, "port": s.port, "protocol": s.protocol, "service": s.service, "product": s.product, "version": s.version, "last_seen": s.last_seen.isoformat()} for s,a in rows]

@router.get("/policies")
async def policies(db: AsyncSession = Depends(get_db)):
    rows = (
        await db.execute(select(ScanPolicy).order_by(ScanPolicy.name))
    ).scalars().all()
    return [
        {
            "id": str(policy.id),
            "slug": policy.slug,
            "name": policy.name,
            "description": policy.description,
            "scan_type": policy.scan_type.value,
            "engines": policy.engines or [],
            "engine_config": policy.engine_config or {},
            "timeout_seconds": policy.timeout_seconds,
            "enabled": policy.enabled,
            "built_in": policy.built_in,
            "created_at": policy.created_at,
            "updated_at": policy.updated_at,
        }
        for policy in rows
    ]
