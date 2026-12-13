# SPDX-License-Identifier: Apache-2.0
"""Zero-AI Windows Task Scheduler watcher for EggAIOS V9 quota recovery.

Runs silently via ``pythonw.exe`` (no CMD window popup). Refreshes a live provider
quota snapshot via ``egg.providers.probe`` (never trusts stale snapshots), checks
both 5-hour and weekly windows, prevents duplicate/manual-paused/lock-conflicting
resumes, and triggers the local EggAIOS Goal resume endpoint when ready.
"""
from __future__ import annotations

import argparse
import errno
import http.client
import json
import msvcrt
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from egg import providers as egg_providers
from egg.quota_auto_resume import QuotaCheckpointStore, check_and_decide_resume, now_iso
from egg.writer_claims import Claims, location

DEFAULT_STATE = Path(r"D:\AI_Website\EggAIOS\.local\v9-quota-resume")


def paid_overage_possible(provider_id: str, probed: dict) -> bool:
    """True unless the probe shows that a resumed run cannot spend extra credits."""
    if probed.get("billing_policy"):
        return True
    if provider_id == "codex":
        return probed.get("credit_balance_available") is not False
    if provider_id == "antigravity":
        return False  # every EggAIOS dispatch passes useG1Credits=false
    if provider_id == "claude":
        return not probed.get("ready")  # ready only after included-usage confirmation
    return True


def refresh_live_quota_snapshot(state_dir: Path, provider_id: str) -> dict:
    """Probe real local CLI/account quota metadata (0 AI inference calls) and persist fresh snapshot."""
    probed = egg_providers.probe(provider_id)
    snapshot = {
        **probed,
        "id": provider_id,
        "observed_at": time.time(),
        "observed_iso": now_iso(),
        "overages_enabled": paid_overage_possible(provider_id, probed),
        "paid_api_fallback": probed.get("billing") == "api",
    }
    snap_path = state_dir / f"quota_snapshot_{provider_id}.json"
    tmp = snap_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(snap_path)
    return snapshot


def trigger_goal_resume(checkpoint: dict) -> dict:
    """Connect resume decision to local EggAIOS Central Goal resume API (loopback only, no paid APIs)."""
    port = checkpoint.get("eggaios_port")
    goal_id = checkpoint.get("goal_id")
    if not port or not goal_id:
        return {"triggered": False, "reason": "no_local_goal_endpoint_configured"}
    port = int(port)
    headers = {
        "Host": f"127.0.0.1:{port}",
        "Origin": f"http://127.0.0.1:{port}",
        "Content-Type": "application/json",
        "X-Egg-Request": "dashboard",
    }
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        revision = checkpoint.get("revision")
        if revision is None:
            conn.request("GET", f"/api/central/goals/{goal_id}/recovery", headers=headers)
            rec_res = conn.getresponse()
            rec_raw = rec_res.read().decode("utf-8", errors="replace")
            if rec_res.status != 200:
                return {"triggered": False, "http_status": rec_res.status, "body": rec_raw[:300]}
            revision = json.loads(rec_raw).get("revision")
        body = json.dumps({
            "revision": revision,
            "evidence": "auto-resumed after dual-window quota recovery",
        }).encode("utf-8")
        conn.request("POST", f"/api/central/goals/{goal_id}/resume", body=body, headers=headers)
        res = conn.getresponse()
        raw = res.read().decode("utf-8", errors="replace")
        return {"triggered": res.status == 200, "http_status": res.status, "revision": revision, "body": raw[:300]}
    except OSError as exc:
        return {"triggered": False, "reason": f"loopback_unreachable:{exc}"}
    finally:
        conn.close()


def _append_event(state_dir: Path, event: dict) -> None:
    log = state_dir / "events.jsonl"
    with log.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"at": now_iso(), **event}, ensure_ascii=False) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="EggAIOS Zero-AI Quota Auto-Resume Watcher")
    parser.add_argument("action", choices=["check", "status", "manual-pause", "probe"])
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--provider", default=None, choices=["antigravity", "claude", "codex"])
    parser.add_argument("--model", default=None)
    parser.add_argument("--reason", default="operator_paused")
    args = parser.parse_args()

    store = QuotaCheckpointStore(args.state)
    if args.action == "status":
        print(json.dumps({"state_dir": str(args.state), "checkpoint": store.load()}, ensure_ascii=False, indent=2))
        return 0

    if args.action == "probe":
        targets = [args.provider] if args.provider else ["antigravity", "claude", "codex"]
        out = {p: refresh_live_quota_snapshot(args.state, p) for p in targets}
        print(json.dumps({p: {"ready": v.get("ready"), "quota": v.get("quota"), "auth": v.get("auth"), "observed_iso": v.get("observed_iso")} for p, v in out.items()}, ensure_ascii=False, indent=2))
        return 0

    if args.action == "manual-pause":
        cp = store.manual_pause(args.reason)
        _append_event(args.state, {"action": "manual_pause", "reason": args.reason})
        print(json.dumps({"status": "manual_paused", "checkpoint": cp}, ensure_ascii=False, indent=2))
        return 0

    lock_file = args.state / "watcher.lock"
    with lock_file.open("a+b") as handle:
        handle.seek(0)
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EDEADLK):
                print(json.dumps({"action": "skip", "reason": "watcher_already_running"}, ensure_ascii=False))
                return 0
            raise

        cp = store.load()
        if not cp:
            decision = {"action": "noop", "reason": "no_checkpoint"}
            _append_event(args.state, decision)
            print(json.dumps(decision, ensure_ascii=False, indent=2))
            return 0

        provider_id = args.provider or cp.get("provider") or "antigravity"
        provider_state = refresh_live_quota_snapshot(args.state, provider_id)
        claims = Claims(location()).listing()
        decision = check_and_decide_resume(
            store,
            provider_state=provider_state,
            active_claims=claims,
            model=args.model or cp.get("model"),
            on_resume=trigger_goal_resume,
        )
        _append_event(args.state, {"provider": provider_id, **decision})
        print(json.dumps(decision, ensure_ascii=False, indent=2))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
