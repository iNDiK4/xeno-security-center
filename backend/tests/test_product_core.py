import unittest
from datetime import datetime
from app.models.finding import Finding, SeverityEnum
from app.services.finding_ingestion import canonical_key, priority_for
from app.services.cve_enrichment import _parse_nvd_datetime, _best_cvss, _apply_epss_record, _apply_kev_record
from app.services.bdu_import import parse_bdu_export
from app.models.cve_cache import CVEDetail
from app.services.risk_engine import calculate_risk
from app.services.audit_chain import entry_digest
from app.models.audit_log import AuditLog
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

    def test_cvss_v4_and_threat_metadata(self):
        metrics={"cvssMetricV31":[{"cvssData":{"baseScore":7.5,"vectorString":"CVSS:3.1/x"}}],"cvssMetricV40":[{"cvssData":{"baseScore":8.8,"vectorString":"CVSS:4.0/x"}}]}
        self.assertEqual(_best_cvss(metrics),(8.8,"CVSS:4.0/x","4.0"))
        detail=CVEDetail(cve_id="CVE-2026-12345")
        _apply_epss_record(detail,{"epss":"0.42","percentile":"0.91"})
        _apply_kev_record(detail,{"dateAdded":"2026-08-01","dueDate":"2026-08-20","requiredAction":"Patch","knownRansomwareCampaignUse":"Known"})
        self.assertEqual(detail.epss_percentile,.91); self.assertTrue(detail.kev_active)

    def test_bdu_csv_import(self):
        data="Идентификатор БДУ;CVE;Описание уязвимости;Способ устранения\nBDU:2026-00001;CVE-2026-12345;Тест;Установить обновление\n".encode("utf-8")
        rows=parse_bdu_export(data,"bdu.csv")
        self.assertEqual(rows[0]["bdu_id"],"BDU:2026-00001")
        self.assertEqual(rows[0]["cve_id"],"CVE-2026-12345")

    def test_priority_score_is_explainable(self):
        sample=finding(risk=0); sample.cvss_score=8.0; sample.epss_score=.4; sample.kev_active=True
        score=calculate_risk(sample)
        self.assertEqual(score,sample.risk_factors["score"])
        self.assertIn("business_criticality",sample.risk_factors)

    def test_audit_chain_detects_mutation(self):
        log=AuditLog(actor="admin",action="POST",resource="/api/test",status_code=200,details={"ok":True},occurred_at=datetime(2026,8,15))
        first=entry_digest(None,log);log.details={"ok":False}
        self.assertNotEqual(first,entry_digest(None,log))


if __name__ == "__main__":
    unittest.main()
