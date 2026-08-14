"""Official GMP integration for the colocated Greenbone Community stack."""
import asyncio
import logging
import re
import time
import uuid
from typing import List

from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import GMP
from gvm.transforms import EtreeTransform

from app.config import settings
from app.models.asset import Asset
from app.models.finding import Finding, SeverityEnum
from app.scanners.base import BaseScanner, ScannerSkipped

log = logging.getLogger(__name__)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def _severity(score: float) -> SeverityEnum:
    if score >= 9: return SeverityEnum.critical
    if score >= 7: return SeverityEnum.high
    if score >= 4: return SeverityEnum.medium
    if score > 0: return SeverityEnum.low
    return SeverityEnum.info


class GreenboneScanner(BaseScanner):
    name = "greenbone"

    async def discover(self, target: str) -> List[Asset]: return []
    async def fingerprint(self, target: str) -> List[Asset]: return []

    async def scan(self, target: str, scan_type: str, config: dict | None = None) -> List[Finding]:
        self.reset_artifact()
        if not settings.GREENBONE_ENABLED:
            raise ScannerSkipped("Greenbone отключён конфигурацией")
        if not settings.GREENBONE_PASSWORD:
            raise RuntimeError("GREENBONE_PASSWORD is not configured")
        config = config or {}
        callback = config.get("_progress_callback")
        task_id, report_id = await asyncio.to_thread(self._create_and_start, target)
        while True:
            status, progress = await asyncio.to_thread(self._task_status, task_id)
            if callback:
                keep_running = await callback(progress, task_id)
                if keep_running is False:
                    await asyncio.to_thread(self._stop, task_id)
                    raise RuntimeError("Greenbone scan cancelled by operator")
            if status.lower() in {"done", "stopped", "interrupted"}: break
            if status.lower() in {"delete requested", "ultimate delete requested"}:
                raise RuntimeError(f"Greenbone task ended as {status}")
            await asyncio.sleep(15)
        if status.lower() != "done":
            raise RuntimeError(f"Greenbone task ended as {status}")
        xml = await asyncio.to_thread(self._report, report_id)
        self.artifact_bytes=xml.encode(); self.artifact_extension="xml"; self.artifact_content_type="application/xml"
        return await self.parse_output(xml)

    def _session(self):
        return GMP(UnixSocketConnection(path=settings.GREENBONE_SOCKET, timeout=90), transform=EtreeTransform())

    def _authenticate(self, gmp):
        gmp.authenticate(settings.GREENBONE_USERNAME, settings.GREENBONE_PASSWORD)

    def version(self) -> str:
        with self._session() as gmp:
            response = gmp.get_version()
            return response.findtext("version", "unknown")

    def _create_and_start(self, target: str) -> tuple[str, str]:
        with self._session() as gmp:
            self._authenticate(gmp)
            suffix = uuid.uuid4().hex[:10]
            created = gmp.create_target(name=f"XENO {target} {suffix}", hosts=[target],
                port_list_id=settings.GREENBONE_PORT_LIST_ID)
            target_id = created.get("id")
            task = gmp.create_task(name=f"XENO assessment {target} {suffix}",
                config_id=settings.GREENBONE_CONFIG_ID, target_id=target_id,
                scanner_id=settings.GREENBONE_SCANNER_ID)
            task_id = task.get("id")
            started = gmp.start_task(task_id)
            report_id = started.findtext("report_id")
            if not task_id or not report_id: raise RuntimeError("Greenbone did not return task/report id")
            return task_id, report_id

    def _task_status(self, task_id: str) -> tuple[str, int]:
        with self._session() as gmp:
            self._authenticate(gmp)
            response = gmp.get_tasks(filter_string=f"uuid={task_id}")
            task = response.find("task")
            if task is None: raise RuntimeError(f"Greenbone task {task_id} disappeared")
            return task.findtext("status", "Unknown"), int(task.findtext("progress", "0") or 0)

    def _stop(self, task_id: str):
        with self._session() as gmp:
            self._authenticate(gmp); gmp.stop_task(task_id)

    def _report(self, report_id: str) -> str:
        with self._session() as gmp:
            self._authenticate(gmp)
            result = gmp.get_report(report_id, filter_string="rows=-1 min_qod=0", ignore_pagination=True, details=True)
            from lxml import etree
            return etree.tostring(result, encoding="unicode")

    async def parse_output(self, raw: str) -> List[Finding]:
        from lxml import etree
        root = etree.fromstring(raw.encode())
        findings = []
        for result in root.xpath(".//result"):
            title = result.findtext("name", "Greenbone finding")
            description = result.findtext("description", "")
            score = float(result.findtext("severity", "0") or 0)
            nvt = result.find("nvt")
            solution = nvt.findtext("solution", "") if nvt is not None else ""
            refs = [node.get("id") for node in result.xpath(".//ref[@type='cve']") if node.get("id")]
            cves = sorted(set(refs + CVE_RE.findall(description + " " + title)))
            qod = float(result.findtext("qod/value", "0") or 0)
            host = result.findtext("host", "")
            port = result.findtext("port", "")
            evidence = f"Host: {host}\nPort: {port}\nQoD: {qod:.0f}\n\n{description}"[:12000]
            findings.append(Finding(title=title, description=description, severity=_severity(score),
                cvss_score=score, cve_ids=cves or None, scanner_engine=self.name,
                scanner_confidence=max(0.0, min(qod / 100, 1.0)), evidence=evidence,
                remediation=solution or None))
        return findings
