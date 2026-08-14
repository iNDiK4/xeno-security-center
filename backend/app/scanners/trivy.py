import asyncio
import json
import logging
from typing import List

from app.scanners.base import BaseScanner, ScannerSkipped, ScannerExecutionError, communicate_cancellable, ScannerCancelled
from app.models.asset import Asset
from app.models.finding import Finding, SeverityEnum

logger = logging.getLogger(__name__)

SEVERITY_MAP = {
    "CRITICAL": SeverityEnum.critical,
    "HIGH": SeverityEnum.high,
    "MEDIUM": SeverityEnum.medium,
    "LOW": SeverityEnum.low,
    "UNKNOWN": SeverityEnum.info,
}


class TrivyScanner(BaseScanner):
    name = "trivy"

    async def discover(self, target: str) -> List[Asset]:
        return []

    async def fingerprint(self, target: str) -> List[Asset]:
        return []

    async def scan(self, target: str, scan_type: str, config: dict | None = None) -> List[Finding]:
        self.reset_artifact()
        findings = []
        scan_target = (config or {}).get("container_image") or (config or {}).get("trivy_target")
        if not scan_target:
            raise ScannerSkipped("Нужен явный config.container_image или config.trivy_target")

        # Determine scan mode
        mode = "filesystem"
        if scan_target.startswith("http://") or scan_target.startswith("https://"):
            mode = "repo"
        elif ":" in scan_target.split("/")[-1]:
            mode = "image"

        cmd = ["trivy", mode, "--format", "json", "--quiet", scan_target]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await communicate_cancellable(proc,timeout=900,callback=self.cancellation_callback)
            if proc.returncode not in (0, 1):
                logger.error(f"Trivy error: {stderr.decode()}")
                return findings
            raw = stdout.decode()
            self.artifact_bytes=stdout; self.artifact_extension="json"; self.artifact_content_type="application/json"
            if raw.strip():
                findings = await self.parse_output(raw)
                for f in findings:
                    f.scanner_engine = self.name
        except ScannerCancelled:
            raise
        except asyncio.TimeoutError:
            logger.error("Trivy scan timed out")
        except Exception as e:
            logger.error(f"Trivy scan error: {e}")
        return findings

    async def parse_output(self, raw: str) -> List[Finding]:
        findings = []
        try:
            data = json.loads(raw)
            results = data.get("Results", []) if isinstance(data, dict) else data
            for result in results:
                target_name = result.get("Target", "")
                vulnerabilities = result.get("Vulnerabilities", [])
                for vuln in vulnerabilities:
                    cve_id = vuln.get("VulnerabilityID", "")
                    pkg = vuln.get("PkgName", "")
                    installed = vuln.get("InstalledVersion", "")
                    fixed = vuln.get("FixedVersion", "")
                    severity = SEVERITY_MAP.get(vuln.get("Severity", "UNKNOWN"), SeverityEnum.info)
                    cvss_scores = vuln.get("CVSS", {})
                    cvss_score = None
                    cvss_vector = None
                    # Try multiple CVSS sources
                    for source in ("nvd", "redhat", "ghsa"):
                        if source in cvss_scores:
                            cvss_score = cvss_scores[source].get("V3Score") or cvss_scores[source].get("V2Score")
                            cvss_vector = cvss_scores[source].get("V3Vector") or cvss_scores[source].get("V2Vector")
                            if cvss_score:
                                break

                    cve_ids = [cve_id] if cve_id.startswith("CVE-") else []
                    title = f"{cve_id}: {vuln.get('Title', '')}" if cve_id else vuln.get('Title', 'Уязвимость Trivy')
                    desc = f"Пакет {pkg} {installed} уязвим."
                    if fixed:
                        desc += f" Исправлено в {fixed}."
                    remediation = f"Обновите пакет {pkg}"
                    if fixed:
                        remediation += f" до версии {fixed}"

                    findings.append(Finding(
                        title=title,
                        description=desc,
                        severity=severity,
                        cvss_score=cvss_score,
                        cvss_vector=cvss_vector,
                        cve_ids=cve_ids or None,
                        cpe=result.get("Type", None),
                        remediation=remediation,
                        scanner_engine=self.name,
                        scanner_confidence=0.9,
                    ))
        except json.JSONDecodeError as e:
            logger.error(f"Trivy parse error: {e}")
        return findings
