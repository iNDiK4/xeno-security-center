import asyncio,json
from app.scanners.base import BaseScanner,ScannerExecutionError,communicate_cancellable
from app.models.asset import Asset
from app.models.finding import Finding,SeverityEnum

class NaabuScanner(BaseScanner):
    name="naabu"; artifact_extension="jsonl"; artifact_content_type="application/x-ndjson"
    async def discover(self,target:str):return []
    async def fingerprint(self,target:str):return []
    async def scan(self,target:str,scan_type:str,config:dict|None=None):
        self.reset_artifact(); cfg=config or {}; ports=str(cfg.get("naabu_ports","top-1000")); rate=str(min(int(cfg.get("naabu_rate",1000)),5000))
        cmd=["naabu","-host",target,"-json","-silent","-rate",rate,"-retries","2"]
        if ports!="top-1000":cmd.extend(["-p",ports])
        proc=await asyncio.create_subprocess_exec(*cmd,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try:out,err=await communicate_cancellable(proc,timeout=min(int(cfg.get("naabu_timeout",1200)),3600),callback=self.cancellation_callback)
        except asyncio.TimeoutError:raise ScannerExecutionError("Naabu превысил лимит времени")
        self.artifact_bytes=out
        if proc.returncode not in (0,1) and not out:raise ScannerExecutionError(err.decode(errors="replace")[:1000] or "Naabu завершился с ошибкой")
        return await self.parse_output(out.decode(errors="replace"))
    async def parse_output(self,raw:str):
        result=[]
        for line in raw.splitlines():
            try:r=json.loads(line)
            except json.JSONDecodeError:continue
            port=r.get("port");host=r.get("ip") or r.get("host")
            if port:result.append(Finding(title=f"Открытый порт {port}/tcp (Naabu)",description=f"Naabu подтвердил доступность TCP-порта {port} на {host}.",severity=SeverityEnum.info,evidence=line[:5000],scanner_engine=self.name,scanner_confidence=.85))
        return result
