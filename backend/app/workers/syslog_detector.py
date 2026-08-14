import asyncio,ipaddress,logging,re
from collections import defaultdict,deque
from datetime import datetime,timedelta
from app.config import settings
from app.database import AsyncSessionLocal
from app.models.security_event import SecurityEvent
from app.services.notifications import enqueue_event
logging.basicConfig(level=logging.INFO);log=logging.getLogger("xeno.detector")
SSH_FAIL=re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
WINDOWS_FAIL=re.compile(r'(?:EventID[=: ]+4625|"EventID"\s*:\s*4625).*?(?:IpAddress|Source Network Address)["=: ]+(?P<ip>[0-9a-fA-F:.]+)',re.I)
attempts=defaultdict(deque)
def source_allowed(ip):
    try:return any(ipaddress.ip_address(ip) in ipaddress.ip_network(c,strict=False) for c in settings.ALLOWED_CIDRS)
    except ValueError:return False
async def store_attack(source_ip,user,target,count,raw):
    async with AsyncSessionLocal() as db:
        title=f"Подозрение на перебор учётных данных с {source_ip}"
        db.add(SecurityEvent(event_type="credential_bruteforce",severity="high",source_ip=source_ip,target=target,title=title,description=f"За 5 минут зарегистрировано {count} неуспешных входов. Пользователь: {user or 'не определён'}",confidence=min(.65+count*.03,.99),event_metadata={"attempts":count,"sample":raw[:500]}))
        await enqueue_event(db,"security.credential_bruteforce","high",{"title":title,"source_ip":source_ip,"target":target,"attempts":count,"user":user})
        await db.commit()
class Protocol(asyncio.DatagramProtocol):
    def datagram_received(self,data,addr):
        if not source_allowed(addr[0]):return
        text=data.decode(errors="replace");m=SSH_FAIL.search(text) or WINDOWS_FAIL.search(text)
        if not m:return
        source=m.groupdict().get("ip") or addr[0];user=m.groupdict().get("user")
        now=datetime.utcnow();q=attempts[source];q.append(now)
        while q and q[0]<now-timedelta(minutes=5):q.popleft()
        if len(q) in (5,10,20,50):asyncio.create_task(store_attack(source,user,addr[0],len(q),text))
async def main():
    loop=asyncio.get_running_loop();transport,_=await loop.create_datagram_endpoint(Protocol,local_addr=("0.0.0.0",5514));log.info("Syslog detector listening on UDP/5514")
    try:await asyncio.Future()
    finally:transport.close()
if __name__=="__main__":asyncio.run(main())
