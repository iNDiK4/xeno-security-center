import asyncio,json,re
from app.scanners.base import BaseScanner,ScannerSkipped,ScannerExecutionError,communicate_cancellable
from app.models.finding import Finding,SeverityEnum

SEV={"Critical":SeverityEnum.critical,"High":SeverityEnum.high,"Medium":SeverityEnum.medium,"Low":SeverityEnum.low,"Negligible":SeverityEnum.info,"Unknown":SeverityEnum.info}
class SyftGrypeScanner(BaseScanner):
    name="syft_grype";artifact_extension="json";artifact_content_type="application/json"
    async def discover(self,target):return []
    async def fingerprint(self,target):return []
    async def scan(self,target,scan_type,config=None):
        self.reset_artifact();image=(config or {}).get("container_image")
        if not image:raise ScannerSkipped("Нужен явный config.container_image; сетевой адрес не является software target")
        if len(image)>300 or not re.fullmatch(r"[A-Za-z0-9._/:@-]+",image):raise ScannerExecutionError("Недопустимый идентификатор container image")
        syft=await asyncio.create_subprocess_exec("syft",image,"-o","syft-json",stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try:sbom,err=await communicate_cancellable(syft,timeout=1800,callback=self.cancellation_callback)
        except asyncio.TimeoutError:raise ScannerExecutionError("Syft превысил лимит времени")
        if syft.returncode!=0:raise ScannerExecutionError(err.decode(errors="replace")[:1000])
        grype=await asyncio.create_subprocess_exec("grype","-o","json",stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        try:out,err=await communicate_cancellable(grype,timeout=1800,callback=self.cancellation_callback,input_data=sbom)
        except asyncio.TimeoutError:raise ScannerExecutionError("Grype превысил лимит времени")
        if grype.returncode not in (0,1):raise ScannerExecutionError(err.decode(errors="replace")[:1000])
        self.artifact_bytes=json.dumps({"sbom":json.loads(sbom),"vulnerabilities":json.loads(out)},ensure_ascii=False).encode()
        return await self.parse_output(out.decode(errors="replace"))
    async def parse_output(self,raw):
        try:data=json.loads(raw)
        except json.JSONDecodeError:return []
        rows=[]
        for m in data.get("matches",[]):
            v=m.get("vulnerability",{});a=m.get("artifact",{});vid=v.get("id","");fix=(v.get("fix") or {}).get("versions") or []
            rows.append(Finding(title=f"{vid}: {a.get('name','пакет')}",description=f"Пакет {a.get('name')} {a.get('version')} уязвим.",severity=SEV.get(v.get("severity"),SeverityEnum.info),cve_ids=[vid] if vid.startswith("CVE-") else None,remediation=f"Обновите до {', '.join(fix)}" if fix else "Проверьте обновление или компенсирующие меры",evidence=json.dumps(m,ensure_ascii=False)[:5000],scanner_engine=self.name,scanner_confidence=.9))
        return rows
