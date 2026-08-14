import hashlib,json
from app.models.audit_log import AuditLog
def entry_digest(previous_hash:str|None,log:AuditLog)->str:
    payload={"previous_hash":previous_hash or "GENESIS","id":str(log.id),"actor":log.actor,"action":log.action,"resource":log.resource,"source_ip":log.source_ip,"status_code":log.status_code,"details":log.details,"occurred_at":log.occurred_at.isoformat()}
    return hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=False,default=str).encode()).hexdigest()
