import unittest

from app.routers.collectors import address_allowed


class CollectorBoundaryTests(unittest.TestCase):
    def test_allowed_private_scope(self):
        self.assertTrue(address_allowed("192.168.3.10"))
        self.assertTrue(address_allowed("10.10.20.30"))

    def test_rejects_public_and_invalid_addresses(self):
        self.assertFalse(address_allowed("203.0.113.10"))
        self.assertFalse(address_allowed("not-an-ip"))

