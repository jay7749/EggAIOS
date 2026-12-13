# SPDX-License-Identifier: Apache-2.0
"""Subscription-first CLI adapters. Only sanitized provider events leave the process boundary."""
from __future__ import annotations

import json
import hashlib
from functools import lru_cache
from contextvars import ContextVar
from contextlib import closing
from dataclasses import dataclass
import os
import queue
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from datetime import datetime
from pathlib import Path
from itertools import count
from . import discussion

from .platforms import EXTRA
from .quota_settings import ANTIGRAVITY_GROUPS, allows_unknown_quota, quota_for_model
IDS = ["codex", "claude", "antigravity", "gemini", "grok", *EXTRA]
CLI_DISPATCH_ADMISSION = frozenset(IDS) - EXTRA.keys()
ROOT = Path(__file__).resolve().parents[1]
# Managed worktrees share project state and can install their own CLI release.
PROJECT = ROOT.parent.parent if ROOT.parent.name == ".local" else ROOT
BIN = PROJECT / ".local" / "bin"
FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
OBSERVED_MODELS: dict[str, set[str]] = {}
OBSERVATION_LOCK = threading.Lock()
QUOTA_READINGS = {}
PLAN_READINGS = {}
CLAUDE_ACCOUNT = ContextVar("claude_authenticated_account",default=None)
_last_claude_account=None
CLAUDE_OVERAGE = {}
RUN_BUDGET = ContextVar("provider_run_budget", default=None)


@dataclass(frozen=True)
class CodexQuota:
    sampled_at: float
    windows: dict
    credits: bool | None
    spend_control_reached: bool | None
    plan: str | None
    sequence: int = 0


CODEX_SAMPLE_SEQUENCE = count()
CODEX_QUOTA: CodexQuota | None = None


class _Stopped(Exception):
    pass


def _check_budget():
    budget = RUN_BUDGET.get()
    if budget and (budget[0].is_set() or time.monotonic() >= budget[1]):
        raise _Stopped("cancelled" if budget[0].is_set() else "timeout")


def child_env():
    names = {
        "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "PROGRAMFILES",
        "PROGRAMFILES(X86)", "PROGRAMDATA", "USERPROFILE", "HOME", "HOMEDRIVE",
        "HOMEPATH", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP", "PATH", "PATHEXT",
        "PROCESSOR_ARCHITECTURE", "USERNAME", "LANG", "LC_ALL", "NUMBER_OF_PROCESSORS",
    }
    env = {k: v for k, v in os.environ.items() if k.upper() in names}
    env.update(CI="1", NO_COLOR="1", DISABLE_AUTOUPDATER="1", AGY_CLI_DISABLE_AUTO_UPDATE="true")
    return env


@lru_cache(maxsize=16)
def _verified_native(path,name,size,mtime,pinned):
    from tools.install_clis import PACKAGES,validate,validate_publisher
    publisher,_,digest=PACKAGES[name]
    try:
        if pinned:
            validate(Path(path),publisher,digest)
        else:
            validate_publisher(Path(path),publisher)
        return True
    except (OSError,ValueError,subprocess.SubprocessError):
        return False


def executable(provider):
    if provider not in IDS:
        raise ValueError("未知的 CLI")
    from tools.install_clis import BIN as local_bin
    if provider == "gemini":
        entry = "gemini/node_modules/@google/gemini-cli/bundle/gemini.js"
        js = local_bin / entry
        if not js.is_file():
            js = BIN / entry
        node = shutil.which("node.exe" if os.name == "nt" else "node")
        return [node, str(js)] if js.is_file() and node else []
    name = {"antigravity": "agy"}.get(provider, provider)
    name += ".exe" if os.name == "nt" else ""
    pinned = BIN / name
    if provider in ("antigravity","grok") and os.name=="nt":
        from tools.windows_path import cmd_path
        # Keep OAuth receipts bound to a matching shared installation when available.
        managed = [path for path in dict.fromkeys((pinned, local_bin / name)) if path.is_file()]
        candidates = managed or [Path(cmd_path(name.removesuffix(".exe")) or ".")]
        for actual in candidates:
            if actual.suffix.lower() != ".exe" or not actual.is_file():
                continue
            stat = actual.stat()
            if _verified_native(str(actual), name, stat.st_size, stat.st_mtime_ns, bool(managed)):
                return [str(actual), "--no-auto-update"] if provider == "grok" and managed else [str(actual)]
        return []
    found = str(pinned) if pinned.is_file() else shutil.which(name)
    return [found] if found else []


def _check(argv, timeout=7, cwd=None):
    process = None
    try:
        _check_budget()
        process = subprocess.Popen(argv, cwd=cwd or (BIN.parent if BIN.parent.exists() else ROOT),
                                   env=child_env(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, creationflags=FLAGS, start_new_session=os.name != "nt")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            _check_budget()
            try:
                out, _ = process.communicate(timeout=0.12)
                return process.returncode, out.decode("utf-8", "replace")
            except subprocess.TimeoutExpired:
                continue
        return 124, ""
    except OSError:
        return 127, ""
    finally:
        if process:
            _terminate(process)
            try:
                # A surviving grandchild can keep stdout open; never wait on it without a bound.
                process.communicate(timeout=2)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                pass


def _classify(message, code=1):
    patterns = (
        ("quota", r"quota.{0,28}(exceed|exhaust|limit|deplet)|usage.limit|out of credits|hit your limit|weekly limit|session limit reached"),
        ("auth", r"unauthori[sz]ed|authenticat|not logged in|please sign in|login required|invalid_grant|401\b"),
        ("permission", r"permission|forbidden|access.denied|not permitted|403\b"),
        ("network", r"econn|dns|network|timed out|connection (?:reset|refused)|service unavailable|bad gateway|failed to connect"),
        ("crash", r"\bpanic\b|segmentation fault|unhandled exception"),
    )
    for category, pattern in patterns:
        if re.search(pattern, message, re.I):
            return category
    return "crash" if code < 0 or code >= 0xC0000000 else "execution"


def _json(raw, default=None):
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return default


def _membership(provider, cmd):
    """Return auth, reason, catalog. All status checks are non-inference commands."""
    if provider == "codex":
        rc, raw = _check(cmd + ["login", "status"])
        catalog = []
        cached = Path.home() / ".codex/models_cache.json"
        if cached.is_file() and cached.stat().st_size < 8_000_000:
            obj = _json(cached.read_text(encoding="utf-8"), {}) or {}
            catalog = [m["slug"] for m in obj.get("models", []) if m.get("visibility") == "list" and m.get("slug")]
        if rc == 0 and "logged in using chatgpt" in raw.lower():
            return "subscription", "已驗證 ChatGPT 登入；模型目錄來自 CLI 快取", catalog
        return "login_required", "需要使用 ChatGPT 登入 Codex CLI", []
    if provider == "claude":
        rc, raw = _check(cmd + ["--safe-mode", "--restricted", "auth", "status"])
        info = _json(raw, {}) or {}
        global _last_claude_account
        account=info.get("email") or info.get("accountId")
        owner=(hashlib.sha256(json.dumps([account,info.get("orgId"),info.get("subscriptionType")]).encode()).hexdigest()
               if isinstance(account,str) and account and info.get("loggedIn") and info.get("authMethod")=="claude.ai" else None)
        CLAUDE_ACCOUNT.set(owner)
        with OBSERVATION_LOCK:
            if owner!=_last_claude_account:
                QUOTA_READINGS.pop("claude",None)
                _last_claude_account=owner
                if owner:
                    try:
                        cache=json.loads((ROOT/".local"/"quota-cache"/(owner+".json")).read_bytes())
                        stamp=cache["observed"]
                        windows=cache["windows"]
                        if (0<=time.time()-stamp<300 and isinstance(windows,dict) and all(isinstance(w,dict) and type(w.get("remaining")) in (float,int)
                                and 0<=w["remaining"]<=100 and type(w.get("reset")) in (int,float,type(None)) for w in windows.values())):
                            # Same shape the live parser stores; windows without a reset still expire with the 300 s observation.
                            QUOTA_READINGS["claude"]=(stamp,windows)
                    except (OSError,KeyError,TypeError,ValueError):pass
        if (not rc and info.get("loggedIn") and info.get("authMethod") == "claude.ai"
                and info.get("apiProvider") == "firstParty" and info.get("subscriptionType")):
            with OBSERVATION_LOCK:
                catalog = sorted(OBSERVED_MODELS.get(provider, ()))
                plan=info.get("subscriptionType")
                PLAN_READINGS[provider]=plan if isinstance(plan,str) and re.fullmatch(r"[\w .()+-]{1,80}",plan) else None
            return "subscription", "已驗證 Claude 會員；模型列表記錄本次啟動後實際使用的模型", catalog
        return "login_required", "需要使用 Claude 會員登入", []
    if provider == "gemini":
        rc, raw = _check(cmd + ["models", "-o", "json"])
        catalog = _json(raw, []) if not rc else []
        return ("unsupported_subscription", "Gemini CLI 已停止服務個人、Pro 與 Ultra 會員。Google 會員請使用 Antigravity。",
                [v["id"] for v in (catalog or []) if isinstance(v, dict) and v.get("id")])
    if provider=="antigravity" and google_auth_type() not in ("","oauth-personal"):
        return "unverified","Google 設定的授權來源非個人 OAuth 或無法驗證；會員推論未啟用",[]
    if provider == "grok" and _custom_grok_config():
        return "unverified", "偵測到 Grok 自訂或受管理設定，尚未能驗證會員計費來源", []
    rc, raw = _check(cmd + ["models"])
    if re.search(r"not authenticated|please sign in|no auth credentials|authentication required", raw, re.I):
        return "login_required", "請先在本機 CLI 完成官方會員登入", []
    if rc != 0 or re.search(r"failed to fetch|refresh failed|cached models|offline mode",raw,re.I):
        return "unknown", "模型清單無法由官方服務驗證，請檢查網路並重新偵測", []
    if provider == "grok":
        catalog = re.findall(r"^\s*[*-]\s+(grok-[\w.-]+)", raw, re.M)
    else:
        catalog = re.findall(r"^\s*((?:gemini|claude|gpt)-[\w.-]+)(?:\s|$)", raw, re.M)
    if catalog:
        return "account_available", "官方 CLI 已回傳帳號模型目錄", list(dict.fromkeys(catalog))
    return "unknown", "未取得可辨識的登入及模型資料", []


def _custom_grok_config():
    folder = Path.home() / ".grok"
    for name in ("config.toml", "managed_config.toml", "requirements.toml"):
        path = folder / name
        if not path.is_file():
            continue
        try:
            if path.stat().st_size > 65536:
                return True
            cfg = tomllib.loads(path.read_text(encoding="utf-8-sig"))
            marketplace = cfg.get("marketplace", {})
            if set(cfg) - {"marketplace"} or not isinstance(marketplace, dict):
                return True
            if set(marketplace) - {"default_skills_installs_purged", "official_marketplace_auto_installed", "sources"}:
                return True
            official = {"name": "xAI Official", "git": "https://github.com/xai-org/plugin-marketplace.git"}
            if marketplace.get("sources", []) not in ([], [official]):
                return True
        except (TypeError, ValueError, OSError):
            return True
    return False


def _consent_stamp(provider, cmd):
    """Bind the operator's declaration to the CLI build and observable profile/config changes."""
    profile = Path.home()
    files = ([profile / ".gemini/antigravity-cli/settings.json"]
             if provider == "antigravity" else [profile / ".grok/config.toml"])
    marks = []
    for path in [Path(cmd[0]), *files]:
        if path.exists():
            stat = path.stat()
            marks.append((str(path), stat.st_size, stat.st_mtime_ns))
    return hashlib.sha256(json.dumps(marks).encode()).hexdigest()


def _consent_path(provider):
    return PROJECT / ".local" / "membership" / (provider + ".json")


def _has_consent(provider, cmd):
    try:
        document = json.loads(_consent_path(provider).read_text(encoding="utf-8"))
        return (0 <= time.time() - document["at"] < 12 * 3600
                and document["binding"] == _consent_stamp(provider, cmd))
    except (OSError, KeyError, TypeError, ValueError):
        return False


def remember_oauth(provider,cmd):
    """Save evidence of a completed official login, never its tokens or browser URL."""
    target=_consent_path(provider)
    target.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile("w",encoding="utf8",dir=target.parent,delete=False) as f:
        json.dump(dict(method="official_oauth",binding=_consent_stamp(provider,cmd)),f)
    os.replace(f.name,target)


def google_auth_type():
    directory = Path.home()/".gemini/antigravity-cli"
    path = directory/"settings.json"
    try:
        settings=json.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else {}
        if settings.get("modelProvider"):
            return "custom"
        configured = str((settings.get("auth") or {}).get("type") or "")
        if configured and configured != "oauth-personal":
            return configured
        active = directory/"cache/acp-auth-state.json"
        if active.is_file():
            return str(json.loads(active.read_bytes()).get("methodId") or "unknown")
        return configured
    except (OSError,ValueError,AttributeError):
        return "unknown"


def oauth_verified(provider,cmd):
    if provider=="antigravity":
        kind=google_auth_type()
        if kind:
            return kind=="oauth-personal"
    elif provider == "grok":
        # The CLI stores several sign-in methods. Read only the method associated
        # with the official host, never return account identifiers or credentials.
        if not grok_personal_login():
            return False
    try:
        record=json.loads(_consent_path(provider).read_text(encoding="utf8"))
        return record.get("method")=="official_oauth" and record["binding"]==_consent_stamp(provider,cmd)
    except (OSError,ValueError,KeyError,TypeError):
        return False


def grok_personal_login():
    path = Path.home() / ".grok/auth.json"
    try:
        if path.stat().st_size > 512_000:
            return False
        data = json.loads(path.read_bytes())
        from urllib.parse import urlsplit
        if not isinstance(data, dict) or len(data) != 1:
            return False
        address, profile = next(iter(data.items()))
        issuer, _, client_id = address.partition("::")
        parsed = urlsplit(issuer)
        return (parsed.scheme == "https" and parsed.netloc == "auth.x.ai"
                and isinstance(profile, dict) and profile.get("auth_mode") == "oidc"
                and issuer == profile.get("oidc_issuer") and client_id == profile.get("oidc_client_id"))
    except (ValueError, OSError, TypeError):
        return False


def confirm_membership(provider):
    if provider not in ("antigravity", "grok") or not sys.stdin.isatty():
        raise SystemExit("請在本機互動終端執行 confirm antigravity 或 confirm grok")
    cmd = executable(provider)
    if not cmd or _membership(provider, cmd)[0] != "account_available":
        raise SystemExit("請先完成個人會員登入。來源無法檢查時不開放推論。")
    print("請在官方帳號頁確認目前 CLI 使用既有個人會員，關閉超額付費、額外點數及自動儲值。")
    print("Google Cloud 專案、企業代付、ADC 或 API 金鑰不能使用此確認。切換帳號前請執行 revoke。")
    if input("完成確認後輸入 MEMBERSHIP ONLY，有效時間 12 小時：") != "MEMBERSHIP ONLY":
        raise SystemExit("未建立確認紀錄")
    target = _consent_path(provider)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=target.parent, delete=False) as f:
        json.dump(dict(at=time.time(), binding=_consent_stamp(provider, cmd)), f)
    os.replace(f.name, target)
    print("已記錄人工會員來源確認。")


def _codex_quota(cmd):
    """Ask the installed CLI for its own rate-limit windows, without a model turn."""
    proc = subprocess.Popen(cmd + ["--no-daemon", "app-server", "--stdio"], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=child_env(),
                            cwd=BIN.parent if BIN.parent.exists() else ROOT,
                            creationflags=FLAGS, start_new_session=os.name != "nt")
    inbox = queue.SimpleQueue()
    def receive():
        for line in proc.stdout:
            event = _json(line)
            if isinstance(event, dict):
                inbox.put(event)
        inbox.put(None)
    thread = threading.Thread(target=receive, daemon=True)
    thread.start()
    def send(obj):
        proc.stdin.write(json.dumps(obj).encode() + b"\n")
        proc.stdin.flush()
    def reply(expected, deadline):
        while time.monotonic() < deadline:
            _check_budget()
            try:
                obj = inbox.get(timeout=0.1)
            except queue.Empty:
                continue
            if obj is None:
                break
            if obj.get("id") == expected:
                result = obj.get("result")
                return result if isinstance(result, dict) else {}
        return {}
    try:
        deadline = time.monotonic() + 5
        send({"id": 1, "method": "initialize", "params": {"clientInfo": {
            "name": "egg_ai_os", "title": "EGG AI OS", "version": "1"}}})
        if not reply(1, deadline):
            return {}
        send({"method": "initialized"})
        send({"id": 2, "method": "account/rateLimits/read", "params": {}})
        snapshot = reply(2, deadline).get("rateLimits")
        return snapshot if isinstance(snapshot, dict) else {}
    except (OSError, ValueError, queue.Empty):
        return {}
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            _terminate(proc)
        thread.join(timeout=2)
        proc.stdout.close()


def google_settings(**overrides):
    return json.dumps({**overrides, "modelProvider": "", "useG1Credits": False})


def google_tier(cmd):
    """Observe the official TUI status line without sending a prompt or altering the profile."""
    if os.name != "nt":
        return None
    try:
        with tempfile.TemporaryDirectory(prefix="egg-tier-", ignore_cleanup_errors=True) as scratch:
            folder = Path(scratch)
            result = folder/"tier.txt"
            wrapper = folder/"read-tier.cmd"
            wrapper.write_text('@echo off\n"%EGG_TIER_PYTHON%" -I "%EGG_TIER_HELPER%"\n', encoding="ascii")
            env = child_env()
            env.pop("CI", None)
            env.update(EGG_TIER_PYTHON=sys.executable, EGG_TIER_RESULT=str(result),
                       EGG_TIER_HELPER=str(ROOT/"tools/antigravity_tier.py"))
            settings = google_settings(statusLine={"type":"command","command":"call read-tier.cmd","enabled":True},
                                       title={"enabled": False})
            hidden = subprocess.STARTUPINFO()
            hidden.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            hidden.wShowWindow = 0
            proc = subprocess.Popen(cmd + ["--settings", settings], env=env, cwd=folder, close_fds=True,
                                    creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=hidden)
            try:
                deadline = time.monotonic() + 12
                while proc.poll() is None and time.monotonic() < deadline:
                    if result.is_file():
                        return result.read_text(encoding="utf8")
                    time.sleep(.15)
            finally:
                _terminate(proc)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return None


def official_quota(provider,cmd):
    args=(["usage","--json"] if provider=="grok" else
          ["--settings",google_settings(disableSlashCommands=False, statusLine={"enabled":False}),"--print","/usage"])
    code,raw=_check(cmd+args,timeout=15)
    if code:
        return {}
    windows={}
    def number(value):
        return type(value) in (int,float) and 0<=value<=100
    def read(obj,label):
        if isinstance(obj,list):
            for i,item in enumerate(obj):
                read(item,f"{label} {i+1}")
        if not isinstance(obj,dict):
            return
        for field in ("remainingPercent","remaining_percent","remainingPercentage","remaining_percentage"):
            if number(obj.get(field)):
                windows[label]={"remaining":obj[field]}
                break
        for key,item in obj.items():
            if isinstance(item,(dict,list)) and re.fullmatch(r"[\w -]{1,48}",key):
                read(item,key if label=="plan" else label+" "+key)
    read(_json(raw), "plan")
    if provider=="antigravity" and not windows:
        for line in raw.splitlines():
            fields = line.split("\t")
            if (len(fields) in (3, 4) and re.fullmatch(r"[\w &()-]{1,64}", fields[0])
                    and re.fullmatch(r"[\w -]{1,48} Remaining", fields[1], re.I)
                    and re.fullmatch(r"\d+(?:\.\d+)?%", fields[2])):
                remaining = float(fields[2][:-1])
                if number(remaining):
                    window = {"remaining": remaining, "group":fields[0], "period":fields[1],
                              "label": f"{fields[0]} · {fields[1]}"}
                    try:
                        reset = datetime.fromisoformat(fields[3] if len(fields)==4 else "")
                        if reset.tzinfo:
                            window["reset"] = int(reset.timestamp())
                    except (ValueError, OverflowError, OSError):
                        pass
                    windows[window["label"]] = window
                continue
            match=re.search(r"(?<![-\d.])(\d+(?:\.\d+)?)\s*%\s*(?:remaining|left)\b|\bremaining\s*[:=]?\s*(\d+(?:\.\d+)?)\s*%",line,re.I)
            if match:
                remaining=float(match.group(1) or match.group(2))
                if number(remaining):
                    windows[f"quota {len(windows)+1}"]={"remaining":remaining}
    return windows


def codex_balance_present(snapshot):
    credits = snapshot.get("credits")
    if not isinstance(credits, dict):
        return None
    available, unlimited = credits.get("hasCredits"), credits.get("unlimited")
    if available is True or unlimited is True:
        return True
    if available is False and unlimited is False:
        return False
    return None


def claude_included_file():
    return ROOT/".local"/"membership"/"claude-included.json"


def claude_control_file():
    return claude_included_file().with_name("claude-dispatch.sqlite3")


def _claude_control(owner):
    path = claude_control_file()
    if not path.exists():
        return None
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            return db.execute("SELECT mode, changed FROM dispatch WHERE account=?", (owner,)).fetchone()
    except (OSError, sqlite3.Error, ValueError):
        return ("unavailable", 0)


def _save_claude_control(owner, mode, observed=None):
    path = claude_control_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with closing(sqlite3.connect(path, timeout=3)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS dispatch(
                account TEXT PRIMARY KEY, mode TEXT NOT NULL, changed REAL NOT NULL)""")
            db.execute("BEGIN IMMEDIATE")
            changed = time.time() if observed is None else observed
            condition = "" if observed is None else " WHERE dispatch.mode!='paused' AND dispatch.changed<=excluded.changed"
            db.execute("""INSERT INTO dispatch VALUES(?,?,?)
                ON CONFLICT(account) DO UPDATE SET mode=excluded.mode, changed=excluded.changed""" + condition,
                (owner, mode, changed))
    except sqlite3.Error as error:
        raise ValueError("無法儲存 Claude 本機派發設定") from error


def claude_admission():
    owner = CLAUDE_ACCOUNT.get()
    if not owner:
        return "unverified"
    control = _claude_control(owner)
    if control and control[0] == "paused":
        return "paused"
    if control and control[0] not in ("confirmed", "unconfirmed"):
        return "unverified"
    with OBSERVATION_LOCK:
        observed, enabled = CLAUDE_OVERAGE.get(owner, (0, None))
    now = time.time()
    if enabled is False and 0 <= now - observed < 300:
        return "included"
    try:
        if control:
            if control[0] != "confirmed":
                return "unverified"
            stamp = control[1]
        else:
            record = json.loads(claude_included_file().read_bytes())
            if record["account"] != owner:
                return "unverified"
            stamp = record["confirmed_at"]
        if 0 <= now - stamp < 43200 and (enabled is not True or stamp > observed):
            return "included"
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return "unverified"


def claude_included_confirmed():
    return claude_admission() == "included"


def _current_claude_member():
    cmd = executable("claude")
    if not cmd or _membership("claude", cmd)[0] != "subscription" or not CLAUDE_ACCOUNT.get():
        raise ValueError("請先完成 Claude 官方會員登入")
    return CLAUDE_ACCOUNT.get()


def confirm_claude_included():
    _save_claude_control(_current_claude_member(), "confirmed")


def revoke_claude_included():
    _save_claude_control(_current_claude_member(), "paused")


def observe_claude_overage(owner, enabled):
    stamp = time.time()
    with OBSERVATION_LOCK:
        previous = CLAUDE_OVERAGE.get(owner)
        if previous is None or stamp >= previous[0]:
            CLAUDE_OVERAGE[owner] = (stamp, enabled)
    if enabled:
        try:
            _save_claude_control(owner, "unconfirmed", observed=stamp)
        except (OSError, ValueError):
            # CLI inference still sees the process-local overage observation.
            pass


def _read_codex_sample(cmd, force):
    global CODEX_QUOTA
    now = time.time()
    with OBSERVATION_LOCK:
        cached = CODEX_QUOTA
        if not force and cached is not None and 0 <= now - cached.sampled_at < 120:
            return cached, "cli-cache"
        sequence = next(CODEX_SAMPLE_SEQUENCE)

    raw = _codex_quota(cmd)
    windows = {}
    for key in ("primary", "secondary"):
        window = raw.get(key)
        if not isinstance(window, dict):
            continue
        used, reset, minutes = window.get("usedPercent"), window.get("resetsAt"), window.get("windowDurationMins")
        if type(used) is not int or not 0 <= used <= 100 or (reset is not None and type(reset) is not int):
            continue
        windows[key] = {"remaining": 100 - used, "reset": reset,
                        "minutes": minutes if type(minutes) is int and minutes > 0 else None}
    cap = raw.get("spendControlReached")
    plan = raw.get("planType")
    sample = CodexQuota(
        sampled_at=now, windows=windows, credits=codex_balance_present(raw), sequence=sequence,
        spend_control_reached=cap if type(cap) is bool else None,
        plan=plan if isinstance(plan, str) and re.fullmatch(r"[\w .()+-]{1,80}", plan) else None,
    )
    with OBSERVATION_LOCK:
        if CODEX_QUOTA is None or CODEX_QUOTA.sequence < sample.sequence:
            CODEX_QUOTA = sample
        return CODEX_QUOTA, "official"


def _apply_codex_sample(status, sample, source):
    now = time.time()
    fresh = sample is not None and 0 <= now - sample.sampled_at < 300
    windows = {key: dict(window) for key, window in sample.windows.items()
               if window["reset"] is None or window["reset"] > now} if fresh else {}
    credits = sample.credits if fresh else None
    cap = sample.spend_control_reached if fresh else None
    status.update(quota_windows=windows, quota=min((window["remaining"] for window in windows.values()), default=None),
                  quota_sampled_at=sample.sampled_at if sample else None, quota_source=source if fresh else "unknown",
                  credit_balance_available=credits, spend_control_reached=cap, plan=sample.plan if fresh else None)
    if cap is True:
        status.update(ready=False, billing_policy="included_only_spend_control",
                      detail="Codex 回報已達支出控制限制，已暫停派發。")
    elif credits is not False or not windows:
        status.update(ready=False, billing_policy="included_only_unverified",
                      detail="未能同時核對 Codex 內含額度及額外點數狀態，已暫停派發。")
    else:
        status.pop("billing_policy", None)
        status.update(ready=True, detail="已驗證 ChatGPT 登入；模型目錄來自 CLI 快取")


def _fresh_windows(windows, sampled, now):
    if type(sampled) not in (int, float) or not 0 <= now - sampled < 300:
        return {}
    return {k: v for k, v in windows.items() if v.get("reset") is None or v["reset"] > now}


def _fresh_antigravity_windows(windows, sampled, now):
    active = _fresh_windows(windows, sampled, now)
    known_groups = {name.casefold() for name in ANTIGRAVITY_GROUPS.values()}
    grouped_windows = {key for key, window in windows.items()
                       if str(window.get("group") or "").casefold() in known_groups}
    if grouped_windows and grouped_windows.isdisjoint(active):
        return {}
    return active


def _quota(provider):
    with OBSERVATION_LOCK:
        sampled, windows = QUOTA_READINGS.get(provider, (None, {}))
    return sampled, _fresh_windows(windows, sampled, time.time())


def probe(provider, include_tier=True):
    if provider in EXTRA:return EXTRA[provider].probe()
    cmd = executable(provider)
    status = dict(id=provider, installed=bool(cmd), version=None, auth="unavailable",
                  ready=False, models=[], quota=None, detail="尚未安裝")
    if provider in ("antigravity","grok"):
        from tools.windows_path import cmd_path
        name="agy" if provider=="antigravity" else "grok"
        resolved=cmd_path(name)
        selected=Path(cmd[0]).resolve() if cmd else None
        status.update(command=name,exe_path=str(selected) if selected else None,cmd_path=resolved,
                      path_matches=bool(selected and resolved and Path(resolved)==selected))
    if cmd:
        rc, version = _check(cmd + ["--version"])
        if rc or not version.strip():
            status.update(installed=False,detail="執行檔存在，但 CLI 版本查詢失敗", auth="unknown")
            return status
        if provider in ("antigravity","grok") and not re.search(r"\b\d+\.\d+\.\d+\b",version):
            status.update(installed=False,detail="官方執行檔未回傳可辨識的版本",auth="unknown")
            return status
        auth, detail, models = _membership(provider, cmd)
        if auth == "account_available":
            if oauth_verified(provider,cmd):
                auth,detail="official_oauth","官方會員 OAuth 已驗證；實際方案與額度依帳戶回報"
            elif _has_consent(provider, cmd):
                auth, detail = "subscription_attested", "官方帳號可用；會員來源由操作者於近 12 小時內確認"
            else:
                auth, detail = "unverified", "帳號可用；請點選會員登入，以官方 OAuth 確認使用來源"
        if auth=="login_required" and provider in ("antigravity","grok"):
            with OBSERVATION_LOCK:
                QUOTA_READINGS.pop(provider,None)
        status.update(version=version.strip().splitlines()[-1], auth=auth, ready=auth in ("subscription", "subscription_attested","official_oauth"),
                      detail=detail, models=models)
        if status["ready"]:
            if provider == "codex":
                sample, source = _read_codex_sample(cmd, force=not include_tier)
                _apply_codex_sample(status, sample, source)
                return status
            if provider=="claude":
                details=discussion.claude_catalog(cmd,child_env(),ROOT)
                status["model_details"]=details
                status["models"]=list(dict.fromkeys([*models,*details]))
            if provider == "antigravity":
                tier = google_tier(cmd) if include_tier else None
                status["plan_tier"] = tier
                status["google_ai_plan"] = tier if tier and re.fullmatch(r"Google AI (Plus|Pro|Ultra)(?: \([^()]+\))?", tier, re.I) else None
                observed = official_quota(provider, cmd)
                status["checked_at"] = int(time.time())
                windows = _fresh_antigravity_windows(observed, status["checked_at"], time.time())
                status["quota_source"] = "official" if windows else "unknown"
            elif provider == "grok":
                windows = official_quota(provider, cmd)
                status.update(quota_sampled_at=time.time() if windows else None,
                              quota_source="official" if windows else "unknown")
            else:
                sampled, windows = _quota(provider)
                status.update(quota_sampled_at=sampled if windows else None,
                              quota_source="cli-cache" if windows else "unknown")
            status["quota_windows"] = windows
            status["quota"] = min((w["remaining"] for w in windows.values()), default=None)
            if provider == "grok":
                # Existing extra credits can be consumed automatically after the weekly allowance.
                # This CLI has no per-request option to restrict a turn to included usage.
                status.update(ready=False, billing_policy="included_only_unverified",
                              detail="Grok 帳戶已登入。CLI 尚未提供可驗證的內含額度派發方式，派發已暫停。")
            if provider == "claude":
                admission = claude_admission()
                if admission == "paused":
                    status.update(ready=False, billing_policy="included_only_paused",
                                  detail="本機 Claude 派發已暫停。重新確認 Usage credits 後可啟用。")
                elif admission != "included":
                    status.update(ready=False, billing_policy="included_only_unverified",
                                  detail="會員已登入。請確認 Claude 官方帳戶的 Usage credits 已關閉，再啟用派發。")
                with OBSERVATION_LOCK:status["plan"]=PLAN_READINGS.get(provider)
    return status


def latest(state):
    """Expose only observed quota windows, including events received after the last probe."""
    snap=dict(state)
    if state["id"] in EXTRA:return snap
    provider=state["id"]
    now=time.time()
    if provider in ("antigravity", "grok") or (provider == "claude" and state.get("billing_policy")):
        # Keep quota and identity from the same observation, including accounts with dispatch paused.
        sampled=state.get("checked_at" if provider == "antigravity" else "quota_sampled_at")
        filter_windows = _fresh_antigravity_windows if provider == "antigravity" else _fresh_windows
        valid = filter_windows(state.get("quota_windows", {}), sampled, now)
        snap.update(quota_windows=valid, quota=min((w["remaining"] for w in valid.values()), default=None),
                    quota_source=state.get("quota_source", "unknown") if valid else "unknown")
        return snap
    with OBSERVATION_LOCK:
        sampled,reading=QUOTA_READINGS.get(provider,(0,{}))
        observed=sorted(OBSERVED_MODELS.get(provider,()))
        codex_sample=CODEX_QUOTA if provider=="codex" else None
    if provider == "codex" and state.get("auth") == "subscription":
        _apply_codex_sample(snap, codex_sample, "cli-cache")
        snap["quota_recheck_required"] = snap["quota_source"] == "unknown"
        if observed:
            snap["models"] = list(dict.fromkeys([*state["models"],*observed]))
        return snap
    if state["ready"]:
        valid=_fresh_windows(reading, sampled, now)
        snap.update(quota_windows=valid,quota=min((w["remaining"] for w in valid.values()),default=None),
                    quota_source="cli-cache" if valid else "unknown",quota_sampled_at=sampled if valid else None)
        if observed:
            snap["models"]=list(dict.fromkeys([*state["models"],*observed]))
    return snap


def _base():
    return dict(ok=False, error=None, text="", session=None, usage={}, model=None, detail="")


def _parse(provider, evt, result):
    """Consume one JSON event. Avoid streaming init records, account fields, or tool arguments."""
    kind = evt.get("type") or evt.get("event")
    if not isinstance(kind, str):
        return None
    if provider == "antigravity" and kind == "step_update":
        step = evt.get("step_update")
        if not result.get("_antigravity_result") and isinstance(step, dict) and step.get("step_type") == "agent_response":
            delta = step.get("text_delta")
            if isinstance(delta, str):
                result["text"] += delta
        return None
    item=evt.get("item")
    if provider=="codex" and kind=="item.completed" and isinstance(item,dict) and item.get("type")=="web_search":
        result["webSearchCalls"]=result.get("webSearchCalls",0)+1
        action=item.get("action")
        url=action.get("url") if isinstance(action,dict) else None
        if isinstance(url,str) and re.fullmatch(r"https?://[^\s<>\x22]{1,1500}",url):
            sources=result.setdefault("sources",[])
            if len(sources)<20 and url not in sources:sources.append(url)
    if kind == "rate_limit_event" and provider == "claude":
        info = evt.get("rate_limit_info") or {}
        if isinstance(info,dict):
            using = info.get("isUsingOverage") is True
            enabled=info.get("overageEnabled")
            owner=CLAUDE_ACCOUNT.get()
            if owner and (using or type(enabled) is bool):
                observe_claude_overage(owner,True if using else enabled)
            if using:
                result.update(error="quota",detail="Claude CLI 回報已轉用額外點數，已停止",
                              _overage_detected=True)
        windows = {}
        raw_windows = info.get("unifiedWindows") if isinstance(info, dict) else None
        if not isinstance(raw_windows, dict):
            return None
        for key, window in raw_windows.items():
            if not isinstance(window, dict):
                continue
            utilization = window.get("utilization")
            if type(utilization) in (int, float) and 0 <= utilization <= 1:
                reset = window.get("resetsAt")
                windows[key] = dict(remaining=round(100 * (1 - utilization), 3),
                                    reset=reset if type(reset) in (int, float) else None)
        with OBSERVATION_LOCK:
            stamp=time.time()
            owner=CLAUDE_ACCOUNT.get()
            if owner==_last_claude_account:
                QUOTA_READINGS[provider] = (stamp, windows)
                if owner:
                    partial=None
                    try:
                        folder=ROOT/".local"/"quota-cache"
                        folder.mkdir(exist_ok=True,parents=True)
                        with tempfile.NamedTemporaryFile("w",dir=folder,delete=False,encoding="utf8") as f:
                            partial=f.name
                            json.dump({"observed":stamp,"windows":windows},f)
                        os.replace(f.name,folder/(owner+".json"))
                        partial=None
                    except OSError:pass
                    finally:
                        if partial:
                            try:os.unlink(partial)
                            except OSError:pass
    if provider=="grok":
        if kind=="thought":
            return None
        if kind=="text" and isinstance(evt.get("data"),str):
            result["text"]+=evt["data"]
            return evt["data"]
        if kind=="end":
            models=evt.get("modelUsage")
            if isinstance(models,dict) and len(models)==1:
                model=next(iter(models))
                if isinstance(model,str) and re.fullmatch(r"grok-[\w.-]{1,110}",model):
                    result["model"]=model
    sid = evt.get("session_id") or evt.get("thread_id") or (evt.get("sessionId") if provider=="grok" else None)
    if isinstance(sid, str) and re.fullmatch(r"[\w.-]{1,128}", sid):
        result["session"] = sid
    if isinstance(evt.get("model"), str):
        result["model"] = evt["model"][:120]
    effort=evt.get("reasoning_effort") or evt.get("effort")
    if isinstance(effort,str) and re.fullmatch(r"[a-z]{1,16}",effort):result["effort"]=effort
    if provider=="claude":
        msg=evt.get("message") or {}
        if kind=="assistant" and isinstance(msg,dict) and isinstance(msg.get("model"),str):
            result["model"]=msg["model"][:120]
        blocks=msg.get("content",[]) if isinstance(msg,dict) else []
        for block in blocks if isinstance(blocks,list) else []:
            if not isinstance(block,dict):continue
            if block.get("type") in ("tool_use","server_tool_use") and block.get("name") in ("WebSearch","web_search"):
                result["_search_tool"]=block.get("id")
            if (block.get("type")=="tool_result" and result.get("_search_tool") and
                    block.get("tool_use_id")==result["_search_tool"] and not block.get("is_error")):
                output=block.get("content")
                content=output if isinstance(output,str) else json.dumps(output,ensure_ascii=False)
                for url in re.findall(r'https?://[^\s\x22<>\\)\]]+',content):
                    sources=result.setdefault("sources",[])
                    if len(sources)<20 and url not in sources:sources.append(url[:1500])
            citations=block.get("citations") or []
            if block.get("type")=="web_search_tool_result":citations=block.get("content") or []
            for citation in citations if isinstance(citations,list) else []:
                url=citation.get("url") if isinstance(citation,dict) else None
                if isinstance(url,str) and re.fullmatch(r"https?://[^\s<>\x22]{1,1500}",url):
                    sources=result.setdefault("sources",[])
                    if len(sources)<20 and url not in sources:sources.append(url)
    body = evt
    if provider == "antigravity" and kind == "result":
        body = evt.get("result") or {}
    if not isinstance(body, dict):
        return None
    if provider == "antigravity":
        sid = body.get("conversation_id")
        if isinstance(sid, str) and re.fullmatch(r"[\w.-]{1,128}", sid):
            result["session"] = sid
    usage = body.get("usage") or body.get("stats") or {}
    if isinstance(usage, dict):
        result["usage"].update({k: v for k, v in usage.items()
                                if type(v) in (int, float) and v >= 0})
    status = body.get("status")
    agy_failed = provider == "antigravity" and kind == "result" and status != "SUCCESS"
    if agy_failed or kind in ("error", "turn.failed") or body.get("is_error") or str(status).lower() == "error":
        failure = body.get("error") or body.get("result") or body.get("message") or body.get("subtype") or ""
        message = json.dumps(failure, ensure_ascii=False)
        error = "cancelled" if agy_failed and status == "CANCELED" else _classify(message)
        reason = failure.get("message") if isinstance(failure, dict) else failure
        if provider == "codex" and result["error"] == "network" and reason == "workspace routing discovery failed":
            # The CLI emits this summary after the actionable transport error.
            error = "network"
        result["error"] = error
        if provider == "antigravity" and result["error"] == "permission":
            result["detail"] = "Antigravity 回報權限不足，請檢查此任務是否要求操作工具或存取工作區"
        return kind
    answer = None
    if kind in ("item.updated","item.completed") and evt.get("item", {}).get("type") == "agent_message":
        answer = evt["item"].get("text")
    elif kind == "result":
        if provider == "antigravity":
            answer = body.get("response")
            result["_antigravity_result"] = isinstance(answer, str) and bool(answer.strip())
        elif isinstance(body.get("result"), str):
            answer = body["result"]
    elif kind == "message" and evt.get("role") == "assistant":
        chunk = evt.get("content")
        if isinstance(chunk, str):
            result["text"] += chunk
            return chunk
    elif kind == "assistant":
        content = (evt.get("message") or {}).get("content", [])
        if isinstance(content, list):
            answer = "".join(v.get("text", "") for v in content if isinstance(v, dict) and v.get("type") == "text")
    if isinstance(answer, str) and answer:
        previous = result["text"]
        result["text"] = answer
        return answer if answer != previous else None
    return kind


def _command(provider, cmd, prompt, scratch):
    if provider == "codex":
        search_mode='web_search="live"' if (discussion.ACTIVE.get() or {}).get("web") else 'web_search="disabled"'
        return cmd + ["--no-daemon", "-a", "never", "exec", "--ignore-user-config", "--ignore-rules",
                      "--disable", "apps", "--disable", "plugins", "--disable", "hooks",
                      "--disable", "shell_tool", "--disable", "multi_agent", "-c", search_mode,
                      "-s", "read-only", "--ephemeral", "--json", "-"], prompt
    if provider == "claude":
        argv=cmd + ["-p", "--safe-mode", "--restricted", "--tools", "", "--strict-mcp-config",
                    "--no-session-persistence", "--output-format", "stream-json", "--verbose"]
        options = discussion.ACTIVE.get() or {}
        if callable(options.get("stream")):
            argv.append("--include-partial-messages")
        image=options.get("image")
        room_text = options.get("claudeRoomText")
        if image or room_text is not None:
            content = []
            if room_text is not None:
                argv += ["--system-prompt",
                         "你是 EggChat 聊天室中的對話角色。第一個文字區塊提供角色設定與參考資料，最後一個文字區塊是要回答的最新使用者訊息。"
                         "依最新訊息的要求回答。歷史訊息只提供引述、來源與先前約定，前次回答的格式不會覆寫最新要求。"
                         "若最新訊息指定精確格式，從參考資料找出答案，只輸出使用者要求的內容。省略解釋、前後綴、引號及 Markdown。"
                         "使用者未指定格式時，可依相容的角色與風格設定自然回覆。"]
            if image:
                mime="image/png" if image["suffix"]==".png" else "image/jpeg"
                content.append({"type":"image","source":{"type":"base64","media_type":mime,"data":image["image"]}})
            content.extend({"type":"text","text":body} for body in (room_text if room_text is not None else (prompt,)))
            return argv+["--input-format","stream-json"],json.dumps({"type":"user","message":{"role":"user","content":content},"parent_tool_use_id":None})+"\n"
        return argv,prompt
    if provider == "antigravity":
        settings = google_settings(toolPermission="strict", statusLine={"enabled": False}, title={"enabled": False})
        user = {"event": "user", "message": {"content": prompt}}
        return cmd + ["--mode", "plan", "--sandbox", "--settings", settings, "--disable-slash-commands",
                      "--input-format", "stream-json", "--output-format", "stream-json"], json.dumps(user) + "\n"
    if provider == "grok":
        path = Path(scratch) / "prompt.txt"
        path.write_text(prompt, encoding="utf-8")
        return cmd + ["--prompt-file", str(path), "--permission-mode", "plan", "--tools", "",
                      "--no-memory", "--no-subagents", "--disable-web-search",
                      "--output-format", "streaming-json"], ""
    return cmd + ["--approval-mode", "plan", "-p", "Answer the input on stdin.",
                  "--output-format", "stream-json"], prompt


def _terminate(process):
    """Stop the CLI process tree with bounded waits. Returns False if it is still alive afterwards.

    Called from finally blocks, so it must never raise or block: an exception here would replace
    the caller's real result (cancelled, timeout, answer) and a stuck tree must not hang probes."""
    if process.poll() is not None:
        return True
    if os.name == "nt":
        system = Path(os.environ["SystemRoot"]) / "System32" / "taskkill.exe"
        try:
            subprocess.run([str(system), "/PID", str(process.pid), "/T", "/F"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=FLAGS, timeout=10)
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    try:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return True


def _stream(argv, payload, cwd, cancel, deadline, provider, on_line):
    result = _base()
    stderr = ""
    events = queue.Queue(maxsize=32)
    stopped = threading.Event()
    def enqueue(event):
        while not stopped.is_set():
            try:
                events.put(event, timeout=0.1)
                return
            except queue.Full:
                pass

    def reader(pipe, name):
        try:
            while not stopped.is_set():
                chunk = pipe.readline(1024 * 1024)
                if not chunk:
                    break
                enqueue((name, chunk.decode("utf-8", "replace")))
        finally:
            enqueue((name, None))
            pipe.close()

    def writer(pipe):
        try:
            pipe.write(payload.encode("utf-8"))
        except (BrokenPipeError, OSError):
            pass
        finally:
            pipe.close()

    process = subprocess.Popen(argv, cwd=cwd, env=child_env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, creationflags=FLAGS, start_new_session=os.name != "nt")
    threads = [threading.Thread(target=reader, args=(process.stdout, "out"), daemon=True),
               threading.Thread(target=reader, args=(process.stderr, "err"), daemon=True),
               threading.Thread(target=writer, args=(process.stdin,), daemon=True)]
    for thread in threads:
        thread.start()
    closed = 0
    bytes_seen = 0
    json_events = 0
    chat = discussion.ACTIVE.get()
    claude_streaming = provider == "claude" and callable((chat or {}).get("stream"))
    claude_complete = False
    claude_partial = ""
    phase = "provider_event"
    try:
        while closed < 2 or process.poll() is None:
            if cancel.is_set() or time.monotonic() >= deadline:
                result["error"] = "cancelled" if cancel.is_set() else "timeout"
                phase = result["error"]
                break
            try:
                name, line = events.get(timeout=0.08)
            except queue.Empty:
                continue
            if line is None:
                closed += 1
                continue
            bytes_seen += len(line)
            if bytes_seen > 12_000_000:
                result.update(error="execution", detail="CLI 輸出超過 12 MB")
                phase = "output_limit"
                break
            if name == "err":
                stderr = (stderr + line)[-12000:]
                continue
            event = _json(line)
            if isinstance(event, dict):
                json_events += 1
                previous = result["text"]
                message = _parse(provider, event, result)
                if result.get("_overage_detected"):
                    break
                if chat:
                    if claude_streaming:
                        if event.get("type") == "result":
                            claude_complete = True
                        elif event.get("type") == "stream_event":
                            partial = event.get("event") or {}
                            if partial.get("type") == "message_start":
                                claude_partial = ""
                            elif partial.get("type") == "content_block_delta":
                                delta = partial.get("delta") or {}
                                if delta.get("type") == "text_delta" and isinstance(delta.get("text"), str):
                                    claude_partial += delta["text"]
                                    result["text"] = claude_partial
                    if result["text"]!=previous:
                        chat["stream"](result["text"])
                if message:
                    on_line(message)
            else:
                stderr = (stderr + line)[-12000:]
        code = process.poll()
        completed = result.pop("_antigravity_result", False)
        if not result["error"] and (code != 0 or not result["text"]):
            result["error"] = _classify(stderr, code or 0)
            phase = "process_exit" if code else "empty_response"
        elif not result["error"] and ((provider == "antigravity" and not completed)
                                        or (claude_streaming and not claude_complete)):
            result["error"] = _classify(stderr)
            phase = "missing_result"
        result["ok"] = not result["error"]
        if not result["ok"]:
            result["diagnostic"] = {"phase":phase,"exit_code":code,"json_events":json_events,
                                    "answer_received":bool(result["text"])}
        if result["ok"] and result["model"]:
            with OBSERVATION_LOCK:
                OBSERVED_MODELS.setdefault(provider, set()).add(result["model"])
        return result
    finally:
        stopped.set()
        _terminate(process)
        for thread in threads:
            thread.join(timeout=2)


def _google_member_error(state):
    from .agy_image import credit_policy_allows

    if (state.get("auth") != "official_oauth" or google_auth_type() != "oauth-personal"
            or not credit_policy_allows(Path.home()/".gemini/antigravity-cli/settings.json")):
        return "permission", "無法確認個人 OAuth 與內含額度設定"
    quota = state.get("quota")
    if state.get("quota_source") != "official" or type(quota) not in (int, float) or not 0 <= quota <= 100:
        return "quota", "Antigravity 會員派發缺少有效的官方額度觀測"
    return None


def _peer_member_error(provider, state, reserve):
    if type(state.get("quota")) not in (int, float) or not 0 <= state["quota"] <= 100:
        return "quota", "跨機派發前無法核對 B 電腦的會員額度"
    included = (
        (provider == "codex" and state.get("auth") == "subscription"
         and state.get("quota_source") == "official" and state.get("credit_balance_available") is False
         and state.get("spend_control_reached") is not True)
        or (provider == "claude" and state.get("auth") == "subscription" and claude_included_confirmed())
    )
    if not included:
        return "unavailable", "跨機派發前無法核對 B 電腦的內含用量及額外費用狀態"
    if state["quota"] <= reserve:
        return "quota", "已達 B 電腦的會員額度保留門檻"
    return None


def run(provider, prompt, cwd, cancel, timeout, on_line):
    peer_included_only = discussion.PEER_INCLUDED_ONLY.get()
    if peer_included_only and provider not in {"codex", "claude", "antigravity", "ollama"}:
        return {**_base(), "dispatchBlocked": True,
                "error": "unavailable", "detail": "此平台未開放跨機內含用量派發"}
    if provider in EXTRA:return EXTRA[provider].run(prompt,cwd,cancel,timeout,on_line)
    result = {**_base(), "dispatchBlocked": True}
    deadline = time.monotonic() + timeout
    if cancel.is_set():
        return {**result, "error": "cancelled"}
    budget_token = RUN_BUDGET.set((cancel, deadline))
    phase = "preflight"
    try:
        state = probe(provider, include_tier=False)
        if cancel.is_set() or time.monotonic() >= deadline:
            return {**result, "error": "cancelled" if cancel.is_set() else "timeout"}
        if not state["ready"]:
            error = "auth" if state["auth"] == "login_required" else "unavailable"
            return {**result, "error": error, "detail": state["detail"]}
        options=discussion.ACTIVE.get()
        if options:
            discussion.validate_choice(provider,state,options,bool(options.get("image")))
        state = quota_for_model(state, (options or {}).get("model"))
        quota = state.get("quota")
        reserve = options["reserve"] if options else discussion.TASK_QUOTA_RESERVE.get()
        block = (_google_member_error(state) if provider == "antigravity" else
                 _peer_member_error(provider, state, reserve) if peer_included_only else None)
        if block:
            return {**result, "error": block[0], "detail": block[1]}
        if quota is None and options and options.get("requireKnownQuota"):
            return {**result, "error": "quota", "detail": "自動續談派發前無法確認會員額度"}
        if quota is not None and quota <= reserve:
            detail = "會員額度視窗已耗盡" if quota <= 0 else "已達會員額度保留門檻"
            return {**result, "error": "quota", "detail": detail}
        if provider == "grok":
            rc, raw = _check(executable(provider) + ["inspect", "--json"], cwd=cwd)
            cfg = _json(raw, {}) or {}
            if rc or not cfg or any(cfg.get(field) for field in ("plugins", "hooks", "mcpServers", "lspServers")):
                return {**result, "error": "permission", "detail": "Grok 工作區包含尚未審查的工具或設定"}
        if cancel.is_set() or time.monotonic() >= deadline:
            return {**result, "error": "cancelled" if cancel.is_set() else "timeout"}
        with tempfile.TemporaryDirectory(prefix="egg-cli-") as scratch:
            phase = "command_options"
            image = provider == "antigravity" and options and options.get("image")
            if image:
                command = executable(provider)
                settings=google_settings(toolPermission="strict",permissions={"deny":[key+"(*)" for key in
                    ("command","read_file","write_file","read_url","execute_url","mcp")]})
            else:
                argv, payload = _command(provider, executable(provider), prompt, scratch)
                argv = discussion.options_for(provider,argv,scratch)
            if cancel.is_set() or time.monotonic() >= deadline:
                return {**result, "error": "cancelled" if cancel.is_set() else "timeout"}
            phase = "dispatch_admission"
            admit = (options or {}).get("admitRoomDispatch")
            if admit:
                if block := admit(state):
                    return {**result, "error": block[0], "detail": block[1]}
            else:
                admit_unknown = discussion.UNKNOWN_QUOTA_ADMISSION.get()
                if admit_unknown is not None and allows_unknown_quota(provider,state) and not admit_unknown(state):
                    return {**result, "error": "quota", "detail": "未知額度已達每小時次數限制"}
            result.pop("dispatchBlocked")
            phase = "process_start"
            if image:
                import asyncio
                from .agy_image import image_turn
                return asyncio.run(image_turn(command,scratch,child_env(),settings,options,prompt,cancel,deadline))
            return _stream(argv, payload, cwd, cancel, deadline, provider, on_line)
    except _Stopped as exc:
        return {**result, "error": str(exc)}
    except PermissionError:
        return {**result, "error": "permission"}
    except sqlite3.Error as exc:
        return {**result, "error": "execution", "detail": "無法寫入本機派發紀錄",
                "diagnostic":{"phase":phase,"exception":type(exc).__name__}}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {**result, "error": "execution", "detail": "CLI 無法完成啟動或執行",
                "diagnostic":{"phase":phase,"exception":type(exc).__name__}}
    finally:
        RUN_BUDGET.reset(budget_token)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("confirm", "revoke", "status","confirm-included","revoke-included"))
    parser.add_argument("provider", choices=IDS)
    args = parser.parse_args()
    if args.action == "confirm":
        confirm_membership(args.provider)
    elif args.action == "revoke":
        _consent_path(args.provider).unlink(missing_ok=True)
        print("會員來源確認已撤銷")
    elif args.action=="confirm-included":
        if args.provider!="claude":
            parser.error("此操作只支援 Claude")
        confirm_claude_included()
        print("已記錄操作者確認 Claude Usage credits 關閉")
    elif args.action=="revoke-included":
        if args.provider!="claude":
            parser.error("此操作只支援 Claude")
        revoke_claude_included()
        print("已暫停本機 Claude 派發")
    else:
        print(json.dumps(probe(args.provider), ensure_ascii=False, indent=2))

