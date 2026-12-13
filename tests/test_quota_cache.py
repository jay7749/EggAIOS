# SPDX-License-Identifier: Apache-2.0
"""Claude quota cache: what the live parser keeps must survive a restart (zero model calls)."""
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from egg import providers as p


class ClaudeQuotaCacheTests(unittest.TestCase):
    def setUp(self):
        token = p.CLAUDE_ACCOUNT.set(None)
        self.addCleanup(p.CLAUDE_ACCOUNT.reset, token)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for patcher in (patch.object(p, "ROOT", self.root), patch.object(p, "_last_claude_account", None),
                        patch.dict(p.QUOTA_READINGS, clear=True), patch.dict(p.PLAN_READINGS, clear=True)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def login(self, account):
        status = {"loggedIn": True, "authMethod": "claude.ai", "apiProvider": "firstParty",
                  "subscriptionType": "test", "accountId": account}
        with patch.object(p, "_check", return_value=(0, json.dumps(status))):
            p._membership("claude", ["test"])

    def observe(self, windows):
        p._parse("claude", {"type": "rate_limit_event", "rate_limit_info": {"unifiedWindows": windows}}, p._base())

    def test_window_without_reset_survives_restart_like_live_reading(self):
        self.login("member-a")
        self.observe({"five_hour": {"utilization": 0.5, "resetsAt": int(time.time()) + 1000},
                      "weekly": {"utilization": 0.1}})
        live = p._quota("claude")[1]
        self.assertEqual({k: v["remaining"] for k, v in live.items()}, {"five_hour": 50, "weekly": 90})
        self.login("member-b")
        self.assertFalse(p._quota("claude")[1])
        self.login("member-a")
        self.assertEqual(p._quota("claude")[1], live)

    def test_malformed_cache_is_still_rejected(self):
        self.login("member-a")
        self.observe({"weekly": {"utilization": 0.1, "resetsAt": int(time.time()) + 1000}})
        cache = next((self.root / ".local" / "quota-cache").glob("*.json"))
        for bad in ({"remaining": 150, "reset": None}, {"remaining": 50, "reset": "soon"}, {"remaining": True, "reset": None}):
            cache.write_text(json.dumps({"observed": time.time(), "windows": {"weekly": bad}}), encoding="utf8")
            self.login("member-b")
            self.login("member-a")
            self.assertFalse(p._quota("claude")[1], bad)

    def test_failed_cache_write_leaves_no_partial_file(self):
        self.login("member-a")
        with patch.object(p.json, "dump", side_effect=OSError("disk full")):
            self.observe({"weekly": {"utilization": 0.1, "resetsAt": int(time.time()) + 1000}})
        self.assertEqual(p._quota("claude")[1]["weekly"]["remaining"], 90)
        self.assertEqual(list((self.root / ".local" / "quota-cache").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
