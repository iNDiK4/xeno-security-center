import asyncio
import json
import logging
from typing import List

from app.scanners.base import BaseScanner, communicate_cancellable, ScannerCancelled
from app.models.asset import Asset
from app.models.finding import Finding, SeverityEnum

logger = logging.getLogger(__name__)

SEVERITY_MAP = {
    "critical": SeverityEnum.critical,
    "high": SeverityEnum.high,
    "medium": SeverityEnum.medium,
    "low": SeverityEnum.low,
    "info": SeverityEnum.info,
}


class NucleiScanner(BaseScanner):
    name = "nuclei"

    async def discover(self, target: str) -> List[Asset]:
        return []

    async def fingerprint(self, target: str) -> List[Asset]:
        return []

    async def scan(self, target: str, scan_type: str, config: dict | None = None) -> List[Finding]:
        self.reset_artifact()
        findings = []
        cmd = ["nuclei", "-u", target, "-jsonl", "-automatic-scan", "-rate-limit", "50", "-concurrency", "10", "-timeout", "10", "-retries", "1"]
        severity = ""
        if config and config.get("severity"):
            severity = config["severity"]
            cmd.extend(["-severity", severity])
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await communicate_cancellable(proc,timeout=600,callback=self.cancellation_callback)
            self.artifact_bytes=stdout; self.artifact_extension="jsonl"; self.artifact_content_type="application/x-ndjson"
            if proc.returncode != 0 and not stdout:
                logger.error(f"Nuclei stderr: {stderr.decode()}")
                return findings
            for line in stdout.decode().strip().split('\n'):
                if not line:
                    continue
                try:
                    result = json.loads(line)
                    findings.extend(await self._parse_result(result))
                except json.JSONDecodeError:
                    continue
        except ScannerCancelled:
            raise
        except asyncio.TimeoutError:
            logger.error("Nuclei scan timed out")
        except Exception as e:
            logger.error(f"Nuclei scan error: {e}")
        return findings

    async def _parse_result(self, result: dict) -> List[Finding]:
        findings = []
        sev = SEVERITY_MAP.get(result.get("info", {}).get("severity", "info"), SeverityEnum.info)
        info = result.get("info", {})
        cve_ids = []
        for ref in info.get("reference", []):
            if ref.startswith("CVE-"):
                cve_ids.append(ref)
        findings.append(Finding(
            title=info.get("name", "Nuclei finding"),
            description=info.get("description", ""),
            severity=sev,
            cve_ids=cve_ids or None,
            remediation=info.get("remediation", None),
            evidence=json.dumps(result, ensure_ascii=False)[:5000],
            scanner_engine=self.name,
            scanner_confidence=0.85,
            cpe=info.get("cpe", None),
        ))
        return findings

    async def parse_output(self, raw: str) -> List[Finding]:
        findings = []
        for line in raw.strip().split('\n'):
            if not line:
                continue
            try:
                result = json.loads(line)
                findings.extend(await self._parse_result(result))
            except json.JSONDecodeError:
                continue
        return findings
