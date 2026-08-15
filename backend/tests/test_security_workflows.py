import uuid
import unittest

from app.middleware.auth import session_permission_error
from app.models.finding import FindingStatusEnum
from app.routers.scans import _is_private_target_allowed
from app.security import digest, passwords
from app.services.asset_resolver import confident_match
from app.services.finding_ingestion import observation_outcome
from app.workers.scan_worker import missing_open_services,missing_assets


class SecurityWorkflowTests(unittest.TestCase):
    def test_partial_inventory_never_closes_services(self):
        existing={("tcp",22),("tcp",443)};observed={("tcp",22)}
        self.assertEqual(missing_open_services(existing,observed,False),set())
        self.assertEqual(missing_open_services(existing,observed,True),{("tcp",443)})

    def test_empty_or_incomplete_discovery_never_marks_assets_missing(self):
        candidates={"a","b"}
        self.assertEqual(missing_assets(candidates,set(),True),set())
        self.assertEqual(missing_assets(candidates,{"a"},False),set())
        self.assertEqual(missing_assets(candidates,{"a"},True),{"b"})
    def test_password_hash_and_digest_auth_primitives(self):
        hashed=passwords.hash("Correct-Horse-9!Battery")
        self.assertTrue(passwords.verify("Correct-Horse-9!Battery",hashed))
        self.assertFalse(passwords.verify("wrong-password",hashed))
        self.assertEqual(digest("token"),digest("token"));self.assertNotEqual(digest("token"),digest("other"))

    def test_rbac_viewer_operator_and_admin(self):
        self.assertIsNotNone(session_permission_error("viewer","POST","/api/scans"))
        self.assertIsNone(session_permission_error("viewer","GET","/api/findings"))
        self.assertIsNone(session_permission_error("scan_operator","POST","/api/scans"))
        self.assertIsNotNone(session_permission_error("scan_operator","POST","/api/users"))
        self.assertIsNone(session_permission_error("admin","POST","/api/users"))

    def test_scan_scope_rejects_public_and_overbroad_networks(self):
        self.assertTrue(_is_private_target_allowed("192.168.3.86"))
        self.assertTrue(_is_private_target_allowed("10.20.0.0/24"))
        self.assertFalse(_is_private_target_allowed("0.0.0.0/0"))
        self.assertFalse(_is_private_target_allowed("203.0.113.20"))

    def test_asset_resolver_requires_strong_or_multiple_signals(self):
        first,second=uuid.uuid4(),uuid.uuid4()
        self.assertIsNone(confident_match({first:.60},1))
        self.assertEqual(confident_match({first:.98},1),first)
        self.assertEqual(confident_match({first:1.35,second:.75},2),first)

    def test_fixed_finding_resurfaces_but_active_remains_observed(self):
        self.assertEqual(observation_outcome(FindingStatusEnum.fixed),(FindingStatusEnum.resurfaced,"resurfaced"))
        self.assertEqual(observation_outcome(FindingStatusEnum.new),(FindingStatusEnum.new,"observed"))
