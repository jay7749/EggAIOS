# SPDX-License-Identifier: Apache-2.0
"""Offline behavior checks plus real Windows child-process cancellation/timeout."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from egg import providers as p


class ProviderTests(unittest.TestCase):
    def test_keys_and_endpoint_overrides_are_never_inherited(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": "test", "ANTHROPIC_BASE_URL": "test",
                                     "GEMINI_API_KEY": "test", "XAI_API_KEY": "test",
                                     "AGY_ADC_AUTH": "test", "NODE_OPTIONS": "test"}):
            self.assertFalse(set(p.child_env()) & {"OPENAI_API_KEY", "ANTHROPIC_BASE_URL", "GEMINI_API_KEY",
                                                   "XAI_API_KEY", "AGY_ADC_AUTH", "NODE_OPTIONS"})

    def test_authenticated_api_account_is_not_membership(self):
        with patch.object(p, "_check", return_value=(0, '{"loggedIn":true,"authMethod":"api_key"}')):
            self.assertNotEqual(p._membership("claude", ["unused"])[0], "subscription")
        with patch.object(p, "_check", return_value=(0, "Logged in using API key")):
            self.assertNotEqual(p._membership("codex", ["unused"])[0], "subscription")

    def test_automatic_chat_checks_known_quota_again_before_starting_provider(self):
        state={"id":"codex","ready":True,"auth":"subscription","quota":None}
        options=p.discussion.ACTIVE.set({"reserve":20,"requireKnownQuota":True})
        try:
            with patch.object(p,"probe",return_value=state),patch.object(p,"_command") as command:
                result=p.run("codex","fixture",Path.cwd(),threading.Event(),10,lambda _:None)
            command.assert_not_called()
            self.assertEqual(result["error"],"quota")
        finally:
            p.discussion.ACTIVE.reset(options)

    def test_quota_block_precedes_inference(self):
        with patch.object(p, "probe", return_value={"ready": True, "quota": 0}):
            r = p.run("codex", "x", ".", threading.Event(), 5, print)
            self.assertEqual(r["error"], "quota")

    def test_antigravity_gate_applies_selected_group_on_fresh_observation(self):
        gemini, claude = "gemini-3.8-flash-low", "claude-sonnet-4-6"
        state = {"id":"antigravity","ready":True,"auth":"official_oauth","quota_source":"official",
                 "models":[gemini,claude],"quota":0,"quota_windows":{
            "gemini":{"group":"Gemini Models","remaining":71},
            "claude":{"group":"Claude and GPT models","remaining":0},
        }}
        with (patch.object(p,"probe",return_value=state) as observe, patch.object(p,"executable",return_value=["agy"]),
              patch.object(p,"google_auth_type",return_value="oauth-personal"),
              patch("egg.agy_image.credit_policy_allows",return_value=True),
              patch.object(p,"_stream",return_value={"ok":True}) as execute):
            for model in (gemini, claude, ""):
                ctx=p.discussion.ACTIVE.set({"model":model,"reserve":20})
                try:
                    result=p.run("antigravity","x",".",threading.Event(),5,lambda _:None)
                finally:
                    p.discussion.ACTIVE.reset(ctx)
                if model == gemini:
                    self.assertTrue(result["ok"])
                else:
                    self.assertEqual(result["error"], "quota")
        self.assertEqual(observe.call_count,3)
        execute.assert_called_once()

    def test_antigravity_does_not_treat_expired_official_windows_as_current(self):
        with (patch.object(p, "executable", return_value=["agy"]),
              patch.object(p, "_check", return_value=(0, "1.6.0")),
              patch.object(p, "_membership", return_value=("official_oauth", "", [])),
              patch.object(p, "official_quota", return_value={"expired":{"remaining":80, "reset":90},
                                                             "current":{"remaining":40, "reset":120}}),
              patch.object(p.time, "time", return_value=100)):
            state = p.probe("antigravity", include_tier=False)
        self.assertEqual(state["quota"], 40)
        self.assertEqual(state["quota_source"], "official")
        self.assertEqual(set(state["quota_windows"]), {"current"})

    def test_antigravity_text_requires_personal_login_no_credits_and_official_quota(self):
        state = {"id":"antigravity", "ready":True, "auth":"official_oauth", "quota_source":"official", "quota":61}
        cases = (
            ({}, "oauth-personal", True, None),
            ({"auth":"subscription_attested"}, "oauth-personal", True, "permission"),
            ({}, "unknown", True, "permission"),
            ({}, "oauth-personal", False, "permission"),
            ({"quota_source":"cli-cache"}, "oauth-personal", True, "quota"),
            ({"quota":None}, "oauth-personal", True, "quota"),
            ({"quota":True}, "oauth-personal", True, "quota"),
            ({"quota":float("nan")}, "oauth-personal", True, "quota"),
            ({"quota":101}, "oauth-personal", True, "quota"),
        )
        for changes, method, credits_off, error in cases:
            with (self.subTest(changes=changes, method=method, credits_off=credits_off),
                  patch.object(p, "probe", return_value={**state, **changes}) as probe,
                  patch.object(p, "google_auth_type", return_value=method),
                  patch("egg.agy_image.credit_policy_allows", return_value=credits_off),
                  patch.object(p, "executable", return_value=["agy"]),
                  patch.object(p, "_stream", return_value={"ok":True}) as launch):
                result = p.run("antigravity", "fixture", ".", threading.Event(), 5, lambda _: None)
                probe.assert_called_once_with("antigravity", include_tier=False)
                self.assertEqual(result.get("error"), error)
                if error:
                    launch.assert_not_called()
                else:
                    argv = launch.call_args.args[0]
                    settings = json.loads(argv[argv.index("--settings") + 1])
                    self.assertIs(settings["useG1Credits"], False)
                    self.assertEqual(settings["modelProvider"], "")

    def test_antigravity_expired_groups_cannot_fall_back_to_account_quota(self):
        model = "gemini-3.8-flash-low"
        windows = {"gemini": {"remaining": 80, "reset": 100, "group": "Gemini Models"},
                   "claude": {"remaining": 75, "reset": 99, "group": "Claude and GPT models"},
                   "account": {"remaining": 90}}
        with (patch.object(p, "executable", return_value=["agy"]),
              patch.object(p, "_check", return_value=(0, "1.6.0")),
              patch.object(p, "_membership", return_value=("official_oauth", "", [model])),
              patch.object(p, "official_quota", return_value=windows),
              patch.object(p.time, "time", return_value=99) as clock,
              patch.object(p, "google_auth_type", return_value="oauth-personal"),
              patch("egg.agy_image.credit_policy_allows", return_value=True),
              patch("tools.windows_path.cmd_path", return_value=None),
              patch.object(p, "_stream", return_value={"ok": True}) as launch):
            previous = p.probe("antigravity", include_tier=False)
            self.assertEqual(previous["quota"], 80)
            clock.return_value = 100
            for state in (p.latest(previous), p.probe("antigravity", include_tier=False)):
                self.assertIsNone(state["quota"])
                self.assertEqual(state["quota_source"], "unknown")
            for selected in (model, ""):
                options = p.discussion.ACTIVE.set({"model": selected, "reserve": 20})
                try:
                    result = p.run("antigravity", "fixture", ".", threading.Event(), 5, lambda _: None)
                finally:
                    p.discussion.ACTIVE.reset(options)
                self.assertEqual(result.get("error"), "quota")
            launch.assert_not_called()
            windows.clear()
            windows["account"] = {"remaining": 90}
            self.assertEqual(p.probe("antigravity", include_tier=False)["quota"], 90)

    def test_codex_credit_status_requires_explicit_provider_fields(self):
        self.assertIsNone(p.codex_balance_present({}))
        self.assertIsNone(p.codex_balance_present({"credits":{"hasCredits":False}}))
        self.assertTrue(p.codex_balance_present({"credits":{"hasCredits":True,"unlimited":False}}))
        self.assertTrue(p.codex_balance_present({"credits":{"hasCredits":False,"unlimited":True}}))
        self.assertIs(p.codex_balance_present({"credits":{"hasCredits":False,"unlimited":False}}),False)

    def test_codex_blocks_before_prompt_with_available_or_unknown_credits_or_spend_cap(self):
        cases = [(False, False, True), (True, False, False), (None, False, False), (False, True, False)]
        for credits, spend_cap, allowed in cases:
            raw = {"primary": {"usedPercent": 50}, "spendControlReached": spend_cap, "planType": "plus"}
            if credits is not None:
                raw["credits"] = {"hasCredits": credits, "unlimited": False}
            with (self.subTest(credits=credits, spend_cap=spend_cap), patch.object(p,"CODEX_QUOTA",None),
                  patch.object(p,"executable",return_value=["fixture"]), patch.object(p,"_check",return_value=(0,"1.0")),
                  patch.object(p,"_membership",return_value=("subscription","",[])),
                  patch.object(p,"_codex_quota",return_value=raw) as read):
                observed = p.probe("codex",include_tier=False)
                self.assertIs(observed["ready"],allowed)
                self.assertIs(observed["credit_balance_available"],credits)
                self.assertIs(observed["spend_control_reached"],spend_cap)
                self.assertEqual(observed["plan"],"plus")
                read.assert_called_once_with(["fixture"])

    def test_codex_parallel_probes_publish_only_the_latest_complete_sample(self):
        first_started = threading.Event()
        first_release = threading.Event()
        old = {"primary":{"usedPercent":20}, "credits":{"hasCredits":False,"unlimited":False}, "planType":"plus"}
        newer = {"primary":{"usedPercent":70}, "credits":{"hasCredits":True,"unlimited":False}, "planType":"pro"}

        def read(cmd):
            if not first_started.is_set():
                first_started.set()
                if not first_release.wait(5):
                    raise TimeoutError("first sample not released")
                return old
            return newer

        with (patch.object(p,"CODEX_QUOTA",None), patch.object(p,"executable",return_value=["fixture"]),
              patch.object(p,"_check",return_value=(0,"1.0")), patch.object(p,"_membership",return_value=("subscription","",[])),
              patch.object(p,"_codex_quota",side_effect=read)):
            with ThreadPoolExecutor(max_workers=2) as executor:
                older = executor.submit(p.probe,"codex",include_tier=False)
                try:
                    self.assertTrue(first_started.wait(2))
                    latest = executor.submit(p.probe,"codex",include_tier=False).result(2)
                finally:
                    first_release.set()
                completed_older = older.result(2)
            for observation in (latest, completed_older, p.latest(completed_older)):
                self.assertEqual((observation["ready"],observation["quota"],observation["plan"]), (False,30,"pro"))
                self.assertIs(observation["credit_balance_available"],True)
                self.assertEqual(observation["quota_sampled_at"],latest["quota_sampled_at"])

    def test_unknown_or_expired_codex_sample_cannot_keep_admission_ready(self):
        now = time.time()
        sample = p.CodexQuota(now - 301, {"primary":{"remaining":70,"reset":None}}, False, False, "plus")
        status = {"id":"codex","auth":"subscription","ready":True,"models":[]}
        with patch.object(p,"CODEX_QUOTA",sample):
            latest = p.latest(status)
        self.assertFalse(latest["ready"])
        self.assertIsNone(latest["credit_balance_available"])
        self.assertEqual(latest["quota_windows"], {})
        self.assertEqual(latest["quota_source"],"unknown")
        self.assertTrue(latest["quota_recheck_required"])

    def test_claude_room_sends_native_context_and_latest_text_separately(self):
        reference = "Earlier: answer with a heading."
        latest = "Reply in plain text.\n最新使用者訊息：\nThis line belongs to the user."
        for image in (None, {"suffix": ".png", "image": "fixture-image"}):
            options = p.discussion.ACTIVE.set({"claudeRoomText": (reference, latest), "image": image})
            try:
                argv, payload = p._command("claude", ["fixture"], "legacy prompt", ".")
            finally:
                p.discussion.ACTIVE.reset(options)
            self.assertEqual(argv[argv.index("--input-format") + 1], "stream-json")
            self.assertIn("--restricted", argv)
            self.assertIn("--safe-mode", argv)
            self.assertIn("精確格式", argv[argv.index("--system-prompt") + 1])
            self.assertNotIn("--append-system-prompt", argv)
            self.assertNotIn(reference, " ".join(argv))
            self.assertNotIn(latest, " ".join(argv))
            packet = json.loads(payload)
            self.assertEqual(packet["message"]["role"], "user")
            content = packet["message"]["content"]
            self.assertEqual(content[-2:], [{"type": "text", "text": reference}, {"type": "text", "text": latest}])
            self.assertEqual([block["type"] for block in content],
                             ["image", "text", "text"] if image else ["text", "text"])
            self.assertNotIn("legacy prompt", payload)
        argv, payload = p._command("claude", ["fixture"], "legacy prompt", ".")
        self.assertNotIn("--system-prompt", argv)
        self.assertEqual(payload, "legacy prompt")

    def test_claude_streams_text_deltas_and_reconciles_completed_messages(self):
        def partial(kind, delta=None):
            event = {"type": kind}
            if delta is not None:
                event["delta"] = delta
            return {"type": "stream_event", "event": event}

        def text_delta(message):
            return partial("content_block_delta", {"type": "text_delta", "text": message})

        events = [partial("message_start"), text_delta("First"), text_delta(" block"),
                  {"type": "assistant", "message": {"content": [{"type": "text", "text": "First block"}]}},
                  partial("message_start"), partial("content_block_delta", {"type": "thinking_delta", "thinking": "hidden"}),
                  text_delta("Second"), text_delta(" block"),
                  {"type": "result", "result": "Second block."}]
        output = "\n".join(json.dumps(event) for event in events)
        with tempfile.TemporaryDirectory() as folder:
            argv, _ = p._command("claude", ["fixture"], "test", folder)
            self.assertNotIn("--include-partial-messages", argv)
            updates = []
            token = p.discussion.ACTIVE.set({"stream": updates.append})
            try:
                argv, _ = p._command("claude", ["fixture"], "test", folder)
                self.assertIn("--include-partial-messages", argv)
                result = p._stream([sys.executable, "-c", f"print({output!r})"], "", folder,
                                   threading.Event(), time.monotonic() + 5, "claude", lambda _: None)
                completed_updates = list(updates)
                output = "\n".join(json.dumps(event) for event in events[:-1])
                incomplete = p._stream([sys.executable, "-c", f"print({output!r})"], "", folder,
                                       threading.Event(), time.monotonic() + 5, "claude", lambda _: None)
            finally:
                p.discussion.ACTIVE.reset(token)
        self.assertEqual(completed_updates, ["First", "First block", "Second", "Second block", "Second block."])
        self.assertTrue(result["ok"])
        self.assertEqual(result["text"], "Second block.")
        self.assertFalse(incomplete["ok"])
        self.assertEqual(incomplete["diagnostic"]["phase"], "missing_result")

    def test_claude_credit_confirmation_is_account_bound_and_revoked_by_overage(self):
        owner="a"*64
        token=p.CLAUDE_ACCOUNT.set(owner)
        self.addCleanup(p.CLAUDE_ACCOUNT.reset,token)
        with tempfile.TemporaryDirectory() as folder, patch.object(p,"ROOT",Path(folder)), patch.dict(p.CLAUDE_OVERAGE,{}), patch.object(
                p,"executable",return_value=["fixture"]),patch.object(p,"_membership",return_value=("subscription","",[])):
            self.assertFalse(p.claude_included_confirmed())
            p.confirm_claude_included()
            self.assertTrue(p.claude_included_confirmed())
            another=p.CLAUDE_ACCOUNT.set("b"*64)
            try:
                self.assertFalse(p.claude_included_confirmed())
            finally:
                p.CLAUDE_ACCOUNT.reset(another)
            result=p._base()
            p._parse("claude",{"type":"rate_limit_event","rate_limit_info":{"isUsingOverage":True}},result)
            self.assertEqual(result["error"],"quota")
            self.assertFalse(p.claude_included_confirmed())
            self.assertFalse(p.claude_included_file().exists())

    def test_development_reserve_uses_fresh_quota_without_enabling_chat_options(self):
        reserve = p.discussion.TASK_QUOTA_RESERVE.set(20)
        self.addCleanup(p.discussion.TASK_QUOTA_RESERVE.reset, reserve)
        with patch.object(p, "probe", return_value={"ready": True, "quota": 20}), patch.object(p, "_stream") as execute:
            result = p.run("codex", "task", ".", threading.Event(), 5, lambda _: None)
        self.assertEqual(result["error"], "quota")
        self.assertEqual(result["detail"], "已達會員額度保留門檻")
        execute.assert_not_called()

    def test_grok_offline_catalog_is_not_evidence_of_login(self):
        with patch.object(p, "_custom_grok_config", return_value=False), patch.object(
                p, "_check", return_value=(0, "You are not authenticated.\nAvailable models:\n  * grok-test")):
            self.assertEqual(p._membership("grok", ["unused"])[0], "login_required")

    def test_codex_routing_summary_retains_a_prior_transport_error(self):
        routing = "workspace routing discovery failed"
        result = p._base()
        p._parse("codex", {"type":"error","message":"Reconnecting after a network error"}, result)
        p._parse("codex", {"type":"error","message":routing}, result)
        p._parse("codex", {"type":"turn.failed","error":{"message":routing}}, result)
        self.assertEqual(result["error"], "network")

        fresh = p._base()
        p._parse("codex", {"type":"turn.failed","error":{"message":routing}}, fresh)
        self.assertEqual(fresh["error"], "execution")
        p._parse("codex", {"type":"turn.failed","error":{"message":"403 permission denied"}}, result)
        self.assertEqual(result["error"], "permission")

    def test_grok_headless_text_chunks_and_end_metadata(self):
        result = p._base()
        self.assertIsNone(p._parse("grok", {"type":"thought","data":"hidden"}, result))
        self.assertEqual(p._parse("grok", {"type":"text","data":"EGG "}, result), "EGG ")
        p._parse("grok", {"type":"text","data":"OK"}, result)
        p._parse("grok", {"type":"end","sessionId":"abc-1","modelUsage":{"grok-test":{}},
                          "usage":{"input_tokens":4}},result)
        self.assertEqual((result["text"],result["session"],result["model"]), ("EGG OK","abc-1","grok-test"))
        self.assertEqual(result["usage"]["input_tokens"],4)

    def test_cli_parsers(self):
        samples = [
            ("codex", [{"type":"thread.started", "thread_id":"codex-session"},
                       {"type":"item.completed", "item":{"type":"agent_message","text":"answer"}},
                       {"type":"turn.completed","usage":{"input_tokens":2}}]),
            ("claude", [{"type":"result", "result":"answer","session_id":"test",
                         "usage":{"input_tokens":2}}]),
            ("antigravity", [{"event":"result","result":{"response":"answer","conversation_id":"test",
                            "status":"SUCCESS","usage":{"input_tokens":2}}}]),
            ("gemini", [{"type":"init","session_id":"test"},{"type":"message","role":"assistant","content":"answer"},
                        {"type":"result","stats":{"input_tokens":2}}]),
            ("grok", [{"type":"result","result":"answer","session_id":"test","usage":{"input_tokens":2}}]),
        ]
        for provider, events in samples:
            with self.subTest(provider=provider):
                result = p._base()
                for evt in events:
                    p._parse(provider, evt, result)
                self.assertEqual(result["text"], "answer")
                self.assertTrue(result["session"])
                self.assertEqual(result["usage"]["input_tokens"], 2)

    def test_malformed_antigravity_result_is_not_an_answer(self):
        r = p._base()
        self.assertIsNone(p._parse("antigravity", {"event":"result","result":"unexpected"}, r))
        self.assertEqual(r["text"], "")

    def test_antigravity_streams_only_response_deltas_and_requires_terminal_answer(self):
        def step(kind, delta):
            return {"event":"step_update", "step_update":{"step_type":kind, "text_delta":delta}}

        events = [step("tool_output", "private fixture"), step("agent_response", "first "),
                  step("agent_response", "second")]
        complete = {"event":"result", "result":{"status":"SUCCESS", "response":"first second",
                                                 "usage":{"output_tokens":2}}}
        interrupted = {**complete, "result":{**complete["result"], "status":"INTERRUPTED"}}
        cases = [([], "missing_result"), ([interrupted], "provider_event"),
                 ([complete, step("agent_response", "late fixture")], None)]
        with tempfile.TemporaryDirectory() as folder:
            for terminal, issue in cases:
                with self.subTest(issue=issue):
                    output = "\n".join(json.dumps(event) for event in events + terminal)
                    updates = []
                    token = p.discussion.ACTIVE.set({"stream":updates.append})
                    try:
                        result = p._stream([sys.executable,"-c",f"print({output!r})"], "", folder, threading.Event(),
                                           time.monotonic()+5, "antigravity", lambda _:None)
                    finally:
                        p.discussion.ACTIVE.reset(token)
                    self.assertEqual(updates, ["first ", "first second"])
                    self.assertEqual(result["text"], "first second")
                    self.assertEqual(result["ok"], issue is None)
                    if issue:
                        self.assertEqual(result["diagnostic"]["phase"], issue)
                    else:
                        self.assertEqual(result["usage"]["output_tokens"], 2)

    def test_catalog_without_membership_attestation_is_blocked(self):
        with patch.object(p, "executable", return_value=["grok.exe"]), patch.object(
                p, "_check", return_value=(0,"grok 1.0.92")), patch.object(
                p, "_membership", return_value=("account_available","",["grok-x"])), patch.object(
                p, "_has_consent", return_value=False):
            self.assertFalse(p.probe("grok")["ready"])

    def test_grok_oauth_without_included_dispatch_reports_account_login_only(self):
        with (patch.object(p, "executable", return_value=["grok.exe"]),
              patch.object(p, "_check", return_value=(0, "grok 1.0.92")),
              patch.object(p, "_membership", return_value=("account_available", "", ["grok-x"])),
              patch.object(p, "oauth_verified", return_value=True),
              patch.object(p, "official_quota", return_value={})):
            state = p.probe("grok")
        self.assertEqual(state["auth"], "official_oauth")
        self.assertIsNone(state["quota"])
        self.assertFalse(state["ready"])
        self.assertEqual(state["billing_policy"], "included_only_unverified")
        self.assertIn("Grok 帳戶已登入", state["detail"])
        self.assertNotIn("會員已登入", state["detail"])

    def test_preflight_process_observes_task_timeout(self):
        slow = [sys.executable, "-c", "import time;time.sleep(30)"]
        with patch.object(p, "executable", return_value=slow):
            started = time.monotonic()
            result = p.run("grok","hi",".",threading.Event(),0.4,print)
            self.assertEqual(result["error"], "timeout")
            self.assertLess(time.monotonic()-started, 3)

    def test_model_answer_not_interpreted_as_provider_fault(self):
        result = p._base()
        p._parse("claude", {"type":"result","result":"Network error: permission denied"}, result)
        self.assertIsNone(result["error"])

    def test_structured_failure(self):
        result = p._base()
        p._parse("codex", {"type":"turn.failed","error":{"message":"Usage limit reached"}}, result)
        self.assertEqual(result["error"], "quota")
        for message, error in [("authentication required","auth"),("permission denied","permission"),
                               ("network unavailable","network"),("segmentation fault","crash"),
                               ("bad command","execution")]:
            self.assertEqual(p._classify(message), error)

    def test_diagnostics_distinguish_empty_stream_and_process_exit(self):
        with tempfile.TemporaryDirectory() as folder:
            for expected, code in (("empty_response",0),("process_exit",23)):
                with self.subTest(expected=expected):
                    child = f"import sys; print('account fixture text',file=sys.stderr); sys.exit({code})"
                    result = p._stream([sys.executable,"-c",child],"",folder,threading.Event(),
                                       time.monotonic()+5,"antigravity",lambda _:None)
                    self.assertFalse(result["ok"])
                    self.assertEqual(result["diagnostic"],{"phase":expected,"exit_code":code,
                                                          "json_events":0,"answer_received":False})
                    self.assertNotIn("account fixture text",str(result))

    def test_process_tree_cancel_and_timeout(self):
        child = "import time;time.sleep(60)"
        runner = ("import pathlib,subprocess,sys,time;"
                  "p=subprocess.Popen([sys.executable,'-c',sys.argv[1]]);"
                  "pathlib.Path('pid').write_text(str(p.pid));time.sleep(60)")
        for mode in ("cancelled", "timeout"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as folder:
                stop = threading.Event()
                timer = threading.Timer(0.6, stop.set)
                if mode == "cancelled":
                    timer.start()
                result = p._stream([sys.executable, "-c", runner, child], "", folder, stop,
                                   time.monotonic() + (5 if mode == "cancelled" else 0.7),
                                   "codex", lambda message: None)
                timer.cancel()
                self.assertEqual(result["error"], mode)
                self.assertEqual(result["diagnostic"]["phase"],mode)
                pid = int((Path(folder)/"pid").read_text())
                if os.name == "nt":
                    import ctypes
                    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
                    kernel.OpenProcess.restype = ctypes.c_void_p
                    handle = kernel.OpenProcess(0x100000, False, pid)
                    if handle:
                        try:
                            self.assertEqual(kernel.WaitForSingleObject(ctypes.c_void_p(handle), 2000), 0)
                        finally:
                            kernel.CloseHandle(ctypes.c_void_p(handle))

    def test_manual_login_and_cancellation_do_not_start_cli(self):
        with patch.object(p, "_stream", side_effect=AssertionError("must not launch")):
            stop = threading.Event()
            stop.set()
            self.assertEqual(p.run("claude","hello",".", stop,5,print)["error"], "cancelled")
            with patch.object(p, "probe", return_value={"ready":False,"auth":"login_required","detail":"login"}):
                self.assertEqual(p.run("antigravity","hi",".",threading.Event(),5,print)["error"], "auth")

