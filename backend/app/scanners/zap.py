import asyncio
import json
import logging
import uuid
from typing import List

import httpx

from app.scanners.base import BaseScanner
from app.models.asset import Asset
from app.models.finding import Finding, SeverityEnum

logger = logging.getLogger(__name__)

ZAP_API = "http://localhost:8080"
SEVERITY_MAP = {
    "High": SeverityEnum.high,
    "Medium": SeverityEnum.medium,
    "Low": SeverityEnum.low,
    "Informational": SeverityEnum.info,
}


class ZAPScanner(BaseScanner):
    name = "zap"

    async def discover(self, target: str) -> List[Asset]:
        return []

    async def fingerprint(self, target: str) -> List[Asset]:
        return []

    async def scan(self, target: str, scan_type: str, config: dict | None = None) -> List[Finding]:
        findings = []
        if not target.startswith("http"):
            target = f"https://{target}"
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                # Start ZAP if not running
                try:
                    await client.get(f"{ZAP_API}/JSON/core/view/version")
                except httpx.ConnectError:
                    logger.warning("ZAP не запущен, пропускаем веб-скан")
                    return findings

                # Start new session
                await client.get(f"{ZAP_API}/JSON/core/action/newSession/")
                # Run active scan
                resp = await client.get(f"{ZAP_API}/JSON/ascan/action/scan/", params={"url": target})
                scan_data = resp.json()
                scan_id = scan_data.get("scan", "0")

                # Poll for completion
                for _ in range(120):
                    await asyncio.sleep(5)
                    status = await client.get(
                        f"{ZAP_API}/JSON/ascan/view/status/", params={"scanId": scan_id}
                    )
                    if status.json().get("status") == "100":
                        break

                # Fetch results
                alerts_resp = await client.get(
                    f"{ZAP_API}/JSON/core/view/alerts/", params={"baseurl": target}
                )
                alerts = alerts_resp.json().get("alerts", [])
                for alert in alerts:
                    findings.extend(self._parse_alert(alert))
        except Exception as e:
            logger.error(f"ZAP scan error: {e}")
        return findings

    def _parse_alert(self, alert: dict) -> List[Finding]:
        findings = []
        severity = SEVERITY_MAP.get(alert.get("riskcode", "0"), SeverityEnum.info)
        if alert.get("riskcode") == "3":
            severity = SeverityEnum.high
        elif alert.get("riskcode") == "2":
            severity = SeverityEnum.medium
        elif alert.get("riskcode") == "1":
            severity = SeverityEnum.low
        elif alert.get("riskcode") == "0":
            severity = SeverityEnum.info

        cve_ids = []
        for ref in alert.get("reference", "").split("\n"):
            ref = ref.strip()
            if ref.startswith("CVE-"):
                cve_ids.append(ref)

        title = alert.get("alert", "ZAP находка")
        desc = alert.get("description", "")
        evidence = alert.get("evidence", None)
        solution = alert.get("solution", None)

        findings.append(Finding(
            title=title,
            description=desc[:2000],
            severity=severity,
            cve_ids=cve_ids or None,
            evidence=evidence[:5000] if evidence else None,
            remediation=solution[:2000] if solution else None,
            scanner_engine=self.name,
            scanner_confidence=0.8,
        ))
        return findings

    async def parse_output(self, raw: str) -> List[Finding]:
        try:
            data = json.loads(raw)
            findings = []
            for alert in data.get("alerts", []):
                findings.extend(self._parse_alert(alert))
            return findings
        except json.JSONDecodeError:
            return []
