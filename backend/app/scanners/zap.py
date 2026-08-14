import asyncio
import json
import logging
import uuid
from typing import List

import httpx

from app.scanners.base import BaseScanner, ScannerExecutionError, ScannerCancelled
from app.config import settings
from app.models.asset import Asset
from app.models.finding import Finding, SeverityEnum

logger = logging.getLogger(__name__)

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
        self.reset_artifact()
        findings = []
        if not target.startswith("http"):
            target = f"https://{target}"
        try:
            api={"apikey":settings.ZAP_API_KEY}
            async with httpx.AsyncClient(timeout=15) as client:
                # Start ZAP if not running
                try:
                    response=await client.get(f"{settings.ZAP_API_URL}/JSON/core/view/version/",params=api)
                    response.raise_for_status()
                except httpx.ConnectError:
                    raise ScannerExecutionError("ZAP API недоступен")

                # Start new session
                await client.get(f"{settings.ZAP_API_URL}/JSON/core/action/newSession/",params=api)
                spider=await client.get(f"{settings.ZAP_API_URL}/JSON/spider/action/scan/",params={**api,"url":target,"maxChildren":"20","recurse":"true"})
                spider_id=spider.json().get("scan")
                for _ in range(60):
                    if self.cancellation_callback and await self.cancellation_callback(0,"") is False:
                        raise ScannerCancelled("Задача отменена оператором")
                    spider_status=await client.get(f"{settings.ZAP_API_URL}/JSON/spider/view/status/",params={**api,"scanId":spider_id})
                    if spider_status.json().get("status")=="100": break
                    await asyncio.sleep(2)
                # Run active scan
                resp = await client.get(f"{settings.ZAP_API_URL}/JSON/ascan/action/scan/", params={**api,"url": target})
                scan_data = resp.json()
                scan_id = scan_data.get("scan", "0")

                # Poll for completion
                for _ in range(120):
                    await asyncio.sleep(5)
                    if self.cancellation_callback and await self.cancellation_callback(0,scan_id) is False:
                        await client.get(f"{settings.ZAP_API_URL}/JSON/ascan/action/stop/",params={**api,"scanId":scan_id})
                        raise ScannerCancelled("Задача отменена оператором")
                    status = await client.get(
                        f"{settings.ZAP_API_URL}/JSON/ascan/view/status/", params={**api,"scanId": scan_id}
                    )
                    if status.json().get("status") == "100":
                        break

                # Fetch results
                alerts_resp = await client.get(
                    f"{settings.ZAP_API_URL}/JSON/core/view/alerts/", params={**api,"baseurl": target}
                )
                alerts = alerts_resp.json().get("alerts", [])
                self.artifact_bytes=json.dumps({"target":target,"alerts":alerts},ensure_ascii=False).encode()
                self.artifact_extension="json";self.artifact_content_type="application/json"
                for alert in alerts:
                    findings.extend(self._parse_alert(alert))
        except (ScannerExecutionError,ScannerCancelled):
            raise
        except Exception as e:
            raise ScannerExecutionError(f"ZAP scan error: {e}") from e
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
