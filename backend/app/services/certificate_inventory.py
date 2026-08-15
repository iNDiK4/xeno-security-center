"""Normalize httpx TLS observations into certificate inventory."""
import hashlib,json
from datetime import datetime,timedelta,timezone
from urllib.parse import urlparse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.asset import AssetCertificate,ExposureChange

def _date(value):
    if not value:return None
    try:return datetime.fromisoformat(str(value).replace("Z","+00:00")).astimezone(timezone.utc).replace(tzinfo=None)
    except (ValueError,TypeError):return None

def parse_httpx_certificate(evidence:str):
    try:data=json.loads(evidence)
    except (json.JSONDecodeError,TypeError):return None
    tls=data.get("tls") or data.get("tls_grab") or data.get("tls-grab")
    if not isinstance(tls,dict):return None
    hashes=tls.get("fingerprint_hash") or tls.get("fingerprint") or {}
    fingerprint=hashes.get("sha256") if isinstance(hashes,dict) else hashes
    if not fingerprint:fingerprint=hashlib.sha256(json.dumps(tls,sort_keys=True,default=str).encode()).hexdigest()
    parsed=urlparse(data.get("url") or data.get("input") or "")
    return {"host":parsed.hostname,"port":parsed.port or 443,"fingerprint":str(fingerprint),"subject":tls.get("subject_dn") or tls.get("subject"),"issuer":tls.get("issuer_dn") or tls.get("issuer"),"serial":tls.get("serial") or tls.get("serial_number"),"not_before":_date(tls.get("not_before")),"not_after":_date(tls.get("not_after") or tls.get("not_after_date"))}

async def ingest_httpx_certificate(db:AsyncSession,*,asset_id,evidence:str,scan_id):
    cert=parse_httpx_certificate(evidence)
    if not cert:return None
    current=(await db.execute(select(AssetCertificate).where(AssetCertificate.asset_id==asset_id,AssetCertificate.port==cert["port"],AssetCertificate.is_current.is_(True)).order_by(AssetCertificate.last_seen.desc()))).scalars().first()
    same=await db.scalar(select(AssetCertificate).where(AssetCertificate.asset_id==asset_id,AssetCertificate.port==cert["port"],AssetCertificate.fingerprint==cert["fingerprint"]))
    now=datetime.utcnow()
    if same:
        same.last_seen=now;same.is_current=True;return same
    if current:current.is_current=False
    row=AssetCertificate(asset_id=asset_id,**{k:v for k,v in cert.items() if k!="host"});db.add(row)
    change="certificate_changed" if current else "certificate_added"
    db.add(ExposureChange(asset_id=asset_id,change_type=change,severity="medium" if current else "info",field="tls_certificate",old_value=current.fingerprint if current else None,new_value=cert["fingerprint"],source="httpx",scan_id=scan_id,details={"port":cert["port"],"subject":cert["subject"],"issuer":cert["issuer"],"not_after":cert["not_after"].isoformat() if cert["not_after"] else None}))
    if cert["not_after"] and cert["not_after"]<=now+timedelta(days=30):
        db.add(ExposureChange(asset_id=asset_id,change_type="certificate_expiring",severity="high" if cert["not_after"]<=now+timedelta(days=7) else "medium",field="tls_certificate",new_value=cert["not_after"].isoformat(),source="httpx",scan_id=scan_id,details={"port":cert["port"],"fingerprint":cert["fingerprint"]}))
    return row
