# SPDX-License-Identifier: Apache-2.0
"""Tests for zero-AI quota exhaustion auto-pause and dual-window auto-resume."""
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest

from egg.quota_auto_resume import (
    QuotaCheckpointStore,
    check_and_decide_resume,
    evaluate_dual_window_quota,
)


class QuotaAutoResumeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.store = QuotaCheckpointStore(Path(self.tmp.name))

    def _provider(self, fh_rem, wk_rem, *, fh_reset=None, wk_reset=None, overages=False, observed_at=1_800_000_000.0, ready=True):
        return {
            "id": "antigravity",
            "ready": ready,
            "observed_at": observed_at,
            "models": ["gemini-4-neon"],
            "overages_enabled": overages,
            "quota_windows": {
                "5h": {"group": "Gemini Models", "period": "5 Hour Limit Remaining", "remaining": fh_rem, "reset": fh_reset},
                "wk": {"group": "Gemini Models", "period": "Weekly Limit Remaining", "remaining": wk_rem, "reset": wk_reset},
            },
        }

    def test_both_five_hour_and_weekly_windows_required_and_overages_forbidden(self):
        now = 1_800_000_000.0
        self.assertFalse(evaluate_dual_window_quota(self._provider(0, 80, fh_reset=now + 3600), now_ts=now)["allowed"])
        self.assertFalse(evaluate_dual_window_quota(self._provider(80, 0, wk_reset=now + 86400), now_ts=now)["allowed"])
        self.assertFalse(evaluate_dual_window_quota(self._provider(80, 80, overages=True), now_ts=now)["allowed"])
        # Stale snapshot (>300s old) must NEVER be treated as recovered
        stale = evaluate_dual_window_quota(self._provider(80, 80, observed_at=now - 600), now_ts=now)
        self.assertFalse(stale["allowed"])
        self.assertEqual(stale["reason"], "stale_quota_snapshot")
        ok = evaluate_dual_window_quota(self._provider(25, 60, observed_at=now), now_ts=now)
        self.assertTrue(ok["allowed"])
        self.assertEqual(ok["reason"], "both_windows_available")

        # Claude included_only_paused & Codex ready=False must be blocked
        self.assertFalse(evaluate_dual_window_quota(
            {"id": "claude", "ready": True, "billing_policy": "included_only_paused", "quota": 90, "observed_at": now},
            now_ts=now,
        )["allowed"])
        self.assertFalse(evaluate_dual_window_quota(
            {"id": "codex", "ready": False, "quota": 90, "observed_at": now},
            now_ts=now,
        )["allowed"])
        # An aggregate number alone does not show that both windows allow work
        aggregate = evaluate_dual_window_quota(
            {"id": "codex", "ready": True, "quota": 50, "observed_at": now}, now_ts=now)
        self.assertEqual((aggregate["allowed"], aggregate["reason"]), (False, "five_hour_unknown+weekly_unknown"))

    def test_claude_and_codex_window_names_are_recognised(self):
        now = 1_800_000_000.0
        claude = {"ready": True, "observed_at": now, "quota_windows": {
            "five_hour": {"remaining": 80, "reset": now + 60}, "seven_day": {"remaining": 0, "reset": now + 600}}}
        self.assertEqual(evaluate_dual_window_quota(claude, now_ts=now)["reason"], "weekly_exhausted")
        claude["quota_windows"]["seven_day"]["remaining"] = 40
        self.assertTrue(evaluate_dual_window_quota(claude, now_ts=now)["allowed"])
        codex = {"ready": True, "observed_at": now, "quota_windows": {
            "primary": {"remaining": 90, "minutes": 300, "reset": now + 60},
            "secondary": {"remaining": 70, "minutes": 10080, "reset": now + 600}}}
        self.assertTrue(evaluate_dual_window_quota(codex, now_ts=now)["allowed"])

    def test_antigravity_official_window_labels_are_recognised(self):
        now = 1_800_000_000.0
        official = {"ready": True, "observed_at": now, "quota_windows": {
            label: {"group": "Gemini Models", "period": period, "remaining": left, "reset": now + 60}
            for label, period, left in (("a", "Five Hour Limit Remaining", 83), ("b", "Weekly Limit Remaining", 20))}}
        self.assertEqual(evaluate_dual_window_quota(official, now_ts=now)["reason"], "both_windows_available")

    def test_failed_resume_is_retried_with_backoff_up_to_the_cap(self):
        now = 1_800_000_000.0
        self.store.pause_on_quota(goal_id="g", session_id="s", worktree="wt", branch="b", commit="c",
                                  remaining_tasks=["t"], next_step="n")
        calls = []

        def broken(_):
            calls.append(1)
            if len(calls) == 2:
                raise OSError("refused")
            return {"triggered": False, "reason": "loopback_unreachable"}

        clock = now
        for attempt in range(1, 4):
            ok = self._provider(50, 50, observed_at=clock)
            out = check_and_decide_resume(self.store, provider_state=ok, now_ts=clock, on_resume=broken)
            self.assertEqual((out["action"], out["retry_count"]), ("retry_later", attempt))
            early = check_and_decide_resume(self.store, provider_state=ok, now_ts=clock + 1, on_resume=broken)
            self.assertIn(early["action"], ("wait", "blocked"))
            clock = out["next_check_after"] + 1
        final = check_and_decide_resume(self.store, provider_state=self._provider(50, 50, observed_at=clock),
                                        now_ts=clock, on_resume=broken)
        self.assertEqual((final["reason"], len(calls)), ("max_retries_reached", 3))

    def test_watcher_does_not_assume_paid_overage_is_off(self):
        from tools.quota_resume_watcher import paid_overage_possible
        self.assertTrue(paid_overage_possible("codex", {"ready": True}))
        self.assertFalse(paid_overage_possible("codex", {"ready": True, "credit_balance_available": False}))
        self.assertTrue(paid_overage_possible("claude", {"ready": False}))
        self.assertTrue(paid_overage_possible("claude", {"ready": True, "billing_policy": "included_only_unverified"}))
        self.assertFalse(paid_overage_possible("antigravity", {"ready": True}))
        self.assertTrue(paid_overage_possible("grok", {"ready": True}))

    def test_pause_saves_checkpoint_releases_lock_and_resumes_once_after_reset(self):
        now = 1_800_000_000.0
        released = []
        cp = self.store.pause_on_quota(
            goal_id="v9-court-core",
            session_id="0d1f5649",
            worktree=r"D:\AI_Website\EggAIOS\.local\wt-v9-integration",
            branch="v9/integration",
            commit="0160e8a",
            remaining_tasks=["discord-player-link"],
            next_step="wire court_core.player_links into discord_court_bot",
            target_files=["egg/discord_court_bot.py"],
            test_summary="640 PASS / 0 FAIL / 1 SKIPPED",
            five_hour_reset_at=now + 600,
            release_lock_fn=lambda: released.append(True),
        )
        self.assertEqual(released, [True])
        self.assertTrue(cp["lock_released"])
        self.assertFalse(cp["overages_allowed"])

        # Before reset time -> wait without calling resume
        before = check_and_decide_resume(self.store, provider_state=self._provider(50, 50), now_ts=now + 100)
        self.assertEqual(before["action"], "wait")
        self.assertEqual(before["reason"], "before_known_reset_time")

        # After reset time, but overlapping worktree lock -> wait
        conflict = check_and_decide_resume(
            self.store,
            provider_state=self._provider(50, 50, observed_at=now + 690),
            active_claims=[{"task": "other-agent", "scope": ["egg/discord_court_bot.py"]}],
            now_ts=now + 700,
        )
        self.assertEqual(conflict["action"], "wait")
        self.assertIn("lock_conflict", conflict["reason"])

        # After reset time and no conflict -> resumes cleanly once, second call skips (no duplicate)
        triggered = []
        res = check_and_decide_resume(
            self.store,
            provider_state=self._provider(50, 50, observed_at=now + 690),
            now_ts=now + 700,
            on_resume=lambda c: triggered.append(c["goal_id"]) or {"ok": True},
        )
        self.assertEqual(res["action"], "resumed")
        self.assertEqual(triggered, ["v9-court-core"])

        dup = check_and_decide_resume(self.store, provider_state=self._provider(50, 50, observed_at=now + 705), now_ts=now + 710)
        self.assertEqual(dup["action"], "skip")
        self.assertEqual(dup["reason"], "already_resumed")

    def test_manual_pause_never_auto_resumes_and_retry_cap_stops_loops(self):
        now = time.time()
        self.store.pause_on_quota(
            goal_id="g1", session_id="s1", worktree="wt", branch="v9/integration",
            commit="0160e8a", remaining_tasks=["t1"], next_step="step1",
        )
        self.store.manual_pause("user_requested")
        res = check_and_decide_resume(self.store, provider_state=self._provider(100, 100), now_ts=now + 10)
        self.assertEqual(res["action"], "skip")
        self.assertEqual(res["reason"], "manual_pause_protected")

        # Retry cap check
        self.store.save({
            "goal_id": "g2", "status": "quota_paused", "manual_pause": False,
            "retry_count": 3, "max_retries": 3,
        })
        capped = check_and_decide_resume(self.store, provider_state=self._provider(100, 100), now_ts=now + 10)
        self.assertEqual(capped["action"], "blocked")
        self.assertEqual(capped["reason"], "max_retries_reached")

    def test_trigger_goal_resume_calls_central_recovery_and_resume_endpoints(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import json
        import threading
        from tools.quota_resume_watcher import trigger_goal_resume

        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(("GET", self.path))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"revision": 7, "action": "resume_task"}).encode("utf-8"))

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                seen.append(("POST", self.path, body))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"alreadyRequested": False}).encode("utf-8"))

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            res = trigger_goal_resume({"goal_id": "goal-123", "eggaios_port": port})
            self.assertTrue(res["triggered"], res)
            self.assertEqual(res["revision"], 7)
            self.assertEqual(seen[0], ("GET", "/api/central/goals/goal-123/recovery"))
            self.assertEqual(seen[1][0], "POST")
            self.assertEqual(seen[1][1], "/api/central/goals/goal-123/resume")
            self.assertEqual(seen[1][2]["revision"], 7)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
