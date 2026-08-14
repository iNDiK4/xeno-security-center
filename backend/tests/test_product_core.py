import unittest
from app.models.finding import Finding, SeverityEnum
from app.services.finding_ingestion import canonical_key, priority_for
from app.services.cve_enrichment import _parse_nvd_datetime
from app.services.remediation import can_transition, default_due_at


def finding(engine="nuclei", cves=None, title="TLS issue", risk=5.0):
    return Finding(title=title, severity=SeverityEnum.medium, scanner_engine=engine,
                   scanner_confidence=.8, cve_ids=cves or [], risk_score=risk)


class ProductCoreTests(unittest.TestCase):
    def test_cross_engine_finding_has_same_canonical_key(self):
        left = finding("nuclei", ["CVE-2025-0001"], "Nuclei title")
        right = finding("greenbone", ["cve-2025-0001"], "Different VT title")
        self.assertEqual(canonical_key(left, "192.0.2.1"), canonical_key(right, "192.0.2.1"))

    def test_non_cve_title_is_normalized(self):
        self.assertEqual(canonical_key(finding(title=" Missing  Header "), "host"),
                         canonical_key(finding(title="missing header"), "host"))

    def test_priority_uses_risk_and_known_exploitation(self):
        self.assertEqual(priority_for(finding(risk=8.6)), "P1")
        kev = finding(risk=2); kev.kev_active = True
        self.assertEqual(priority_for(kev), "P1")
        self.assertEqual(priority_for(finding(risk=4.5)), "P3")

    def test_nvd_timestamps_are_database_datetimes(self):
        self.assertEqual(_parse_nvd_datetime("2026-06-16T21:48:34.703Z").year, 2026)
        self.assertIsNone(_parse_nvd_datetime("not-a-date"))

    def test_remediation_transitions_and_sla(self):
        self.assertTrue(can_transition("new", "in_progress"))
        self.assertFalse(can_transition("verified", "new"))
        start = _parse_nvd_datetime("2026-08-15T00:00:00Z")
        self.assertEqual((default_due_at("critical", start) - start).days, 1)


if __name__ == "__main__":
    unittest.main()
