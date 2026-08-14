import asyncio
import pathlib
import unittest
from app.models.finding import SeverityEnum
from app.scanners.greenbone import GreenboneScanner


class GreenboneNormalizationTests(unittest.TestCase):
    def test_report_preserves_cve_qod_evidence_and_solution(self):
        raw = (pathlib.Path(__file__).parent / "fixtures" / "greenbone-report.xml").read_text()
        rows = asyncio.run(GreenboneScanner().parse_output(raw))
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row.severity, SeverityEnum.high)
        self.assertEqual(row.cve_ids, ["CVE-2025-12345"])
        self.assertEqual(row.scanner_confidence, .99)
        self.assertIn("QoD: 99", row.evidence)
        self.assertEqual(row.remediation, "Install the vendor update.")


if __name__ == "__main__": unittest.main()
