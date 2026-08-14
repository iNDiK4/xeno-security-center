import asyncio
import unittest
from pathlib import Path

from app.models.finding import SeverityEnum
from app.scanners.httpx_probe import HttpxScanner
from app.scanners.naabu import NaabuScanner
from app.scanners.nmap import NmapScanner
from app.scanners.nuclei import NucleiScanner
from app.scanners.syft_grype import SyftGrypeScanner
from app.scanners.trivy import TrivyScanner
from app.scanners.zap import ZAPScanner

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class ScannerFixtureContractTests(unittest.TestCase):
    def test_nmap_xml_contract(self):
        rows = asyncio.run(NmapScanner().parse_output(load("nmap-report.xml")))
        self.assertEqual(len(rows), 2)
        vuln = next(row for row in rows if row.cve_ids)
        self.assertEqual(vuln.cve_ids, ["CVE-2025-12345"])
        self.assertEqual(vuln.cvss_score, 9.1)

    def test_nuclei_jsonl_contract(self):
        rows = asyncio.run(NucleiScanner().parse_output(load("nuclei-report.jsonl")))
        self.assertEqual(rows[0].severity, SeverityEnum.high)
        self.assertEqual(rows[0].cve_ids, ["CVE-2025-12345"])

    def test_zap_json_contract(self):
        rows = asyncio.run(ZAPScanner().parse_output(load("zap-report.json")))
        self.assertEqual(rows[0].severity, SeverityEnum.medium)
        self.assertEqual(rows[0].remediation, "Set the header")

    def test_trivy_json_contract(self):
        rows = asyncio.run(TrivyScanner().parse_output(load("trivy-report.json")))
        self.assertEqual(rows[0].severity, SeverityEnum.critical)
        self.assertEqual(rows[0].cvss_score, 9.8)
        self.assertIn("1.1", rows[0].remediation)

    def test_grype_json_contract(self):
        rows = asyncio.run(SyftGrypeScanner().parse_output(load("grype-report.json")))
        self.assertEqual(rows[0].scanner_engine, "syft_grype")
        self.assertEqual(rows[0].cve_ids, ["CVE-2025-12345"])

    def test_naabu_jsonl_contract(self):
        rows = asyncio.run(NaabuScanner().parse_output(load("naabu-report.jsonl")))
        self.assertEqual(len(rows), 1); self.assertIn("443", rows[0].title)

    def test_httpx_jsonl_contract(self):
        rows = asyncio.run(HttpxScanner().parse_output(load("httpx-report.jsonl")))
        self.assertEqual(len(rows), 1); self.assertIn("nginx", rows[0].description)

