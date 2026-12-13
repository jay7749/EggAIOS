# SPDX-License-Identifier: Apache-2.0
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from egg import providers
from egg.quota_settings import api_months, configure, quota_for_model, snapshot
from egg.storage import Store


class ModelQuotaTests(unittest.TestCase):
    def test_known_group_uses_its_tightest_window_and_keeps_unclassified_limits(self):
        state = {"id":"antigravity","models":["gemini-3.8-flash-low","claude-opus-4-6-thinking","other"],
                 "quota":0,"quota_windows":{
                     "weekly":{"group":"Gemini Models","remaining":81},
                     "five-hour":{"group":"Gemini models","remaining":54},
                     "claude":{"group":"Claude and GPT models","remaining":0},
                     "account":{"remaining":43},
                 }}
        gemini = quota_for_model(state, "gemini-3.8-flash-low")
        self.assertEqual((gemini["quota_group"], gemini["quota"]), ("Gemini Models", 43))
        self.assertEqual(set(gemini["quota_windows"]), {"weekly", "five-hour", "account"})
        claude = quota_for_model(state, "claude-opus-4-6-thinking")
        self.assertEqual((claude["quota_group"], claude["quota"]), ("Claude and GPT models", 0))
        self.assertEqual(state["quota"], 0)
        self.assertEqual(len(state["quota_windows"]), 4)

    def test_defaults_other_providers_and_unrecognized_windows_keep_aggregate(self):
        state = {"id":"antigravity","models":["gemini-3.8-flash-low","experimental-model"],
                 "quota":0,"quota_windows":{"raw":{"remaining":0}}}
        for model in (None, "gemini-3.8-flash-low", "experimental-model", "gemini-unknown"):
            self.assertIs(quota_for_model(state, model), state)
        codex = {**state, "id":"codex"}
        self.assertIs(quota_for_model(codex, "gemini-3.8-flash-low"), codex)

    def test_missing_group_cannot_borrow_another_groups_quota(self):
        gemini = "gemini-3.8-flash-low"
        claude = "claude-sonnet-4-6"
        state = {"id": "antigravity", "models": [gemini, claude], "quota": 80, "quota_source": "official",
                 "quota_windows": {"gemini": {"group": "Gemini Models", "remaining": 80},
                                   "account": {"remaining": 90}}}
        for model in (claude, None):
            with self.subTest(model=model):
                scoped = quota_for_model(state, model)
                self.assertIsNone(scoped["quota"])
                self.assertEqual(scoped["quota_source"], "unknown")
                self.assertEqual(scoped["quota_windows"], {})
        self.assertEqual(quota_for_model(state, claude)["quota_group"], "Claude and GPT models")
        self.assertEqual(quota_for_model(state, gemini)["quota"], 80)
        self.assertEqual(state["quota"], 80)

    def test_expired_group_cannot_start_inference_through_another_group(self):
        gemini = "gemini-3.8-flash-low"
        claude = "claude-sonnet-4-6"
        windows = {"gemini": {"group": "Gemini Models", "remaining": 80, "reset": 120},
                   "claude": {"group": "Claude and GPT models", "remaining": 0, "reset": 90}}
        with (patch.object(providers, "executable", return_value=["agy"]),
              patch.object(providers, "_check", return_value=(0, "1.6.0")),
              patch.object(providers, "_membership", return_value=("official_oauth", "", [gemini, claude])),
              patch.object(providers, "official_quota", return_value=windows),
              patch.object(providers.time, "time", return_value=100),
              patch.object(providers, "google_auth_type", return_value="oauth-personal"),
              patch("egg.agy_image.credit_policy_allows", return_value=True),
              patch("tools.windows_path.cmd_path", return_value=None),
              patch.object(providers, "_stream", return_value={"ok": True}) as launch):
            for model in (claude, "", gemini):
                token = providers.discussion.ACTIVE.set({"model": model, "reserve": 20})
                try:
                    result = providers.run("antigravity", "synthetic", ".", threading.Event(), 5, lambda _:None)
                finally:
                    providers.discussion.ACTIVE.reset(token)
                with self.subTest(model=model):
                    if model == gemini:
                        self.assertTrue(result["ok"])
                    else:
                        self.assertEqual(result.get("error"), "quota")
            launch.assert_called_once()
            command = launch.call_args.args[0]
            self.assertEqual(command[command.index("--model") + 1], gemini)


class MonthlyApiExpenseTests(unittest.TestCase):
    def setUp(self):
        self.store = Store(Path(self.enterContext(tempfile.TemporaryDirectory())))
        self.providers = ["codex", "claude"]
        self.subscription = {"amount":"650", "currency":"TWD"}

    def expense(self, month, amount="0.1250"):
        return {"month":month, "currency":"USD", "amount":amount}

    def save(self, expense=None, remove=None, reserve=20):
        payload = {"reserve":reserve, "billing":{"subscription":self.subscription,"api":expense}}
        if remove is not None:
            payload["api_month"] = remove
        return configure(self.store,self.providers,"codex",payload)

    def test_legacy_month_is_preserved_and_specific_month_can_be_revised_or_removed(self):
        october = self.expense("2026-10")
        november = self.expense("2026-11", "1.2345")
        december = self.expense("2026-12", "2")
        self.store.configure("billing-codex", {"subscription":self.subscription,"api":october})
        self.assertEqual(api_months(self.store,self.providers), {"codex":[october],"claude":[]})
        self.save(november)
        self.save(december)
        amended = self.expense("2026-11", "3.5000")
        self.save(amended)
        self.assertEqual(api_months(self.store,self.providers)["codex"], [december,amended,october])
        self.assertEqual(self.save(remove="2026-10")["billing"], {"subscription":self.subscription,"api":amended})
        self.assertEqual(self.save()["billing"], {"subscription":self.subscription,"api":None})
        self.assertEqual(api_months(self.store,self.providers)["codex"], [december])

    def test_concurrent_saves_preserve_each_month_and_invalid_request_is_atomic(self):
        months = [self.expense(f"2026-{month:02d}") for month in range(1,7)]
        with ThreadPoolExecutor(max_workers=6) as writers:
            list(writers.map(self.save, months))
        self.assertEqual(api_months(self.store,self.providers)["codex"], months[::-1])
        with self.assertRaisesRegex(ValueError,"有效的 API 費用月份"):
            self.save(remove="2026-99",reserve=88)
        self.assertEqual(snapshot(self.store,self.providers)["codex"]["reserve"],20)
        self.assertEqual(api_months(self.store,self.providers)["codex"], months[::-1])
