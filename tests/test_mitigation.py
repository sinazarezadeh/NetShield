"""Tests for the mitigation layer (blocklist + iptables dry-run)."""
from __future__ import annotations

import time
import unittest
from unittest.mock import MagicMock, patch

from netshield.mitigation.iptables import IPTablesController
from netshield.mitigation.blocklist import BlocklistManager


class TestIPTablesControllerDryRun(unittest.TestCase):
    def setUp(self):
        self.iptables = IPTablesController(dry_run=True)

    def test_block_returns_true_in_dry_run(self):
        self.assertTrue(self.iptables.block_ip("10.0.0.1"))

    def test_unblock_returns_true_in_dry_run(self):
        self.assertTrue(self.iptables.unblock_ip("10.0.0.1"))

    def test_initialize_does_not_raise(self):
        self.iptables.initialize()
        self.assertTrue(self.iptables._initialized)

    def test_list_blocked_returns_list(self):
        result = self.iptables.list_blocked()
        self.assertIsInstance(result, list)


class TestBlocklistManager(unittest.TestCase):
    def _make_manager(self):
        iptables = IPTablesController(dry_run=True)
        return BlocklistManager(iptables, redis_client=None)

    def test_block_ip(self):
        mgr = self._make_manager()
        result = mgr.block("10.0.0.5")
        self.assertTrue(result)
        self.assertTrue(mgr.is_blocked("10.0.0.5"))

    def test_block_idempotent(self):
        mgr = self._make_manager()
        mgr.block("10.0.0.5")
        result = mgr.block("10.0.0.5")  # second call
        self.assertFalse(result)

    def test_unblock_ip(self):
        mgr = self._make_manager()
        mgr.block("10.0.0.6")
        result = mgr.unblock("10.0.0.6")
        self.assertTrue(result)
        self.assertFalse(mgr.is_blocked("10.0.0.6"))

    def test_unblock_nonexistent_returns_false(self):
        mgr = self._make_manager()
        result = mgr.unblock("99.99.99.99")
        self.assertFalse(result)

    def test_whitelist_prevents_block(self):
        mgr = self._make_manager()
        mgr.add_to_whitelist("127.0.0.1")
        result = mgr.block("127.0.0.1")
        self.assertFalse(result)
        self.assertFalse(mgr.is_blocked("127.0.0.1"))

    def test_get_blocked_returns_dict(self):
        mgr = self._make_manager()
        mgr.block("10.0.0.7")
        mgr.block("10.0.0.8")
        blocked = mgr.get_blocked()
        self.assertIn("10.0.0.7", blocked)
        self.assertIn("10.0.0.8", blocked)

    def test_block_duration_stored(self):
        mgr = self._make_manager()
        duration = 3600
        before = time.time()
        mgr.block("10.0.0.9", duration=duration)
        blocked = mgr.get_blocked()
        expire_at = blocked["10.0.0.9"]
        self.assertGreaterEqual(expire_at, before + duration - 1)
        self.assertLessEqual(expire_at, before + duration + 2)


if __name__ == "__main__":
    unittest.main()
