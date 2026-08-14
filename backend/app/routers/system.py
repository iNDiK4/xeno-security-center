import asyncio
import ipaddress
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from app.database import get_db
from app.models.asset import Asset
from app.models.service import NetworkService
from app.models.scan import ScanJob, ScanStatusEnum

router = APIRouter(prefix="/api/system", tags=["Система"])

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
async def policies():
    return [
      {"id":"discovery","name":"Обнаружение локальной сети","status":"active","schedule":"Каждые 6 часов","scope":"192.168.3.0/24"},
      {"id":"exposure","name":"Контроль внешней поверхности","status":"active","schedule":"Ежедневно","scope":"Известные активы"},
      {"id":"vulnerability","name":"Полная проверка уязвимостей","status":"manual","schedule":"Вручную","scope":"Критичные активы"},
      {"id":"cis","name":"CIS Benchmark / hardening","status":"requires-agent","schedule":"Не настроено","scope":"Linux и Windows"},
    ]
