import asyncio,json
from app.scanners.base import BaseScanner,ScannerExecutionError,communicate_cancellable
from app.models.finding import Finding,SeverityEnum

class HttpxScanner(BaseScanner):
    name="httpx";artifact_extension="jsonl";artifact_content_type="application/x-ndjson"
    async def discover(self,target):return []
    async def fingerprint(self,target):return []
    async def scan(self,target,scan_type,config=None):
        self.reset_artifact();cfg=config or {};cmd=["pd-httpx","-u",target,"-json","-silent","-status-code","-title","-tech-detect","-web-server","-ip","-cname","-tls-probe","-follow-redirects","-timeout",str(min(int(cfg.get("httpx_timeout",10)),30)),"-retries","1"]
        proc=await asyncio.create_subprocess_exec(*cmd,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try:out,err=await communicate_cancellable(proc,timeout=900,callback=self.cancellation_callback)
        except asyncio.TimeoutError:raise ScannerExecutionError("httpx превысил лимит времени")
        self.artifact_bytes=out
        if proc.returncode not in (0,1) and not out:raise ScannerExecutionError(err.decode(errors="replace")[:1000] or "httpx завершился с ошибкой")
        return await self.parse_output(out.decode(errors="replace"))
    async def parse_output(self,raw):
        rows=[]
        for line in raw.splitlines():
            try:r=json.loads(line)
            except json.JSONDecodeError:continue
            url=r.get("url") or r.get("input");status=r.get("status_code");tech=r.get("tech") or []
            rows.append(Finding(title=f"Веб-сервис {url}",description=f"HTTP {status or 'unknown'}; title: {r.get('title') or '—'}; technologies: {', '.join(tech) or 'не определены'}",severity=SeverityEnum.info,evidence=line[:5000],scanner_engine=self.name,scanner_confidence=.9))
        return rows
