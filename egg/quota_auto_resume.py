# SPDX-License-Identifier: Apache-2.0
"""Zero-AI quota exhaustion auto-pause and recovery watcher for EggAIOS Goals.

Reuses ``egg.quota_settings.quota_for_model`` and ``egg.writer_claims`` so that:
  * Both 5-hour and weekly quota windows must allow execution before resuming.
  * Manually paused tasks (``manual_pause=True`` or ``status='manual_paused'``) NEVER auto-resume.
  * AI Credit overages and paid cloud APIs are strictly forbidden (``paid_allowed=False``).
  * Duplicate starts, lock conflicts, and infinite retries are prevented deterministically.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any, Callable, Sequence

from .quota_settings import quota_for_model
from .writer_claims import normalize, paths_overlap

MAX_RETRIES_DEFAULT = 3
MAX_SNAPSHOT_AGE_SECONDS = 300


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def evaluate_dual_window_quota(
    provider_state: dict[str, Any],
    *,
    model: str | None = None,
    now_ts: float | None = None,
    min_remaining: int = 1,
    max_snapshot_age_seconds: int = MAX_SNAPSHOT_AGE_SECONDS,
) -> dict[str, Any]:
    """Check both 5-hour and weekly quota windows without calling any AI model.

    Rejects stale snapshots (older than ``max_snapshot_age_seconds``) and forbids overages/paid fallback.
    """
    now = time.time() if now_ts is None else float(now_ts)
    if (
        provider_state.get("overages_enabled")
        or provider_state.get("paid_api_fallback")
        or provider_state.get("billing_policy") == "included_only_paused"
    ):
        return {
            "allowed": False,
            "reason": "overages_or_paid_forbidden",
            "five_hour": None,
            "weekly": None,
            "next_reset_at": None,
        }

    observed_at = provider_state.get("observed_at")
    if not isinstance(observed_at, (int, float)) or (now - float(observed_at)) > max_snapshot_age_seconds:
        return {
            "allowed": False,
            "reason": "stale_quota_snapshot",
            "five_hour": None,
            "weekly": None,
            "next_reset_at": None,
        }

    if provider_state.get("ready") is False:
        return {
            "allowed": False,
            "reason": "provider_not_ready",
            "five_hour": None,
            "weekly": None,
            "next_reset_at": None,
        }

    scoped = quota_for_model(provider_state, model) if model else provider_state
    windows = scoped.get("quota_windows") or {}

    five_hour: dict[str, Any] | None = None
    weekly: dict[str, Any] | None = None
    for key, win in windows.items():
        if not isinstance(win, dict):
            continue
        period = str(win.get("period") or key).casefold()
        minutes = win.get("minutes")  # Codex names its windows primary/secondary and reports their length
        if any(word in period for word in ("5 hour", "5h", "five_hour", "five hour")) or minutes == 300:
            five_hour = win
        elif "week" in period or "seven_day" in period or minutes == 10080:
            weekly = win

    def _window_ok(win: dict[str, Any] | None, label: str) -> tuple[bool, str | None, float | None]:
        if win is None:
            return False, f"{label}_unknown", None
        rem = win.get("remaining")
        reset = win.get("reset")
        reset_ts = float(reset) if isinstance(reset, (int, float)) else None
        if rem is None:
            return False, f"{label}_unknown", reset_ts
        if int(rem) >= min_remaining:
            return True, None, reset_ts
        if reset_ts is not None and now >= reset_ts:
            return True, None, reset_ts
        return False, f"{label}_exhausted", reset_ts

    fh_ok, fh_reason, fh_reset = _window_ok(five_hour, "five_hour")
    wk_ok, wk_reason, wk_reset = _window_ok(weekly, "weekly")

    resets = [r for r in (fh_reset, wk_reset) if r is not None and r > now]
    next_reset = max(resets) if resets else None
    if fh_ok and wk_ok:
        return {
            "allowed": True,
            "reason": "both_windows_available",
            "five_hour": five_hour,
            "weekly": weekly,
            "next_reset_at": next_reset,
        }
    reasons = [r for r in (fh_reason, wk_reason) if r]
    return {
        "allowed": False,
        "reason": "+".join(reasons),
        "five_hour": five_hour,
        "weekly": weekly,
        "next_reset_at": next_reset,
    }


class QuotaCheckpointStore:
    """Atomic JSON checkpoint store for quota-paused Goals."""

    def __init__(self, state_dir: Path):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.checkpoint_path = self.dir / "checkpoint.json"
        self.log_path = self.dir / "watcher.log"

    def load(self) -> dict[str, Any] | None:
        if not self.checkpoint_path.is_file():
            return None
        return json.loads(self.checkpoint_path.read_text(encoding="utf-8"))

    def save(self, data: dict[str, Any]) -> dict[str, Any]:
        payload = {**data, "updated_at": now_iso()}
        tmp = self.checkpoint_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self.checkpoint_path)
        return payload

    def pause_on_quota(
        self,
        *,
        goal_id: str,
        session_id: str,
        worktree: str,
        branch: str,
        commit: str,
        remaining_tasks: Sequence[str],
        next_step: str,
        target_files: Sequence[str] = (),
        test_summary: str = "",
        five_hour_reset_at: float | None = None,
        weekly_reset_at: float | None = None,
        release_lock_fn: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        """Save full handoff checkpoint on quota exhaustion and safely release own worktree lock."""
        lock_released = False
        if release_lock_fn is not None:
            release_lock_fn()
            lock_released = True
        return self.save({
            "goal_id": goal_id,
            "session_id": session_id,
            "worktree": worktree,
            "branch": branch,
            "commit": commit,
            "test_summary": test_summary,
            "remaining_tasks": list(remaining_tasks),
            "next_step": next_step,
            "target_files": normalize(list(target_files)) if target_files else [],
            "status": "quota_paused",
            "manual_pause": False,
            "lock_released": lock_released,
            "five_hour_reset_at": five_hour_reset_at,
            "weekly_reset_at": weekly_reset_at,
            "retry_count": 0,
            "max_retries": MAX_RETRIES_DEFAULT,
            "overages_allowed": False,
            "paid_api_allowed": False,
        })

    def manual_pause(self, reason: str = "operator_paused") -> dict[str, Any]:
        cp = self.load() or {}
        cp.update({"status": "manual_paused", "manual_pause": True, "manual_pause_reason": reason})
        return self.save(cp)


def check_and_decide_resume(
    store: QuotaCheckpointStore,
    *,
    provider_state: dict[str, Any],
    active_claims: Sequence[dict[str, Any]] = (),
    model: str | None = None,
    now_ts: float | None = None,
    on_resume: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Deterministic zero-AI decision gate for resuming a quota-paused Goal."""
    now = time.time() if now_ts is None else float(now_ts)
    cp = store.load()
    if not cp:
        return {"action": "noop", "reason": "no_checkpoint"}

    # Rule 6: Manually paused tasks MUST NEVER auto-resume
    if cp.get("manual_pause") or cp.get("status") == "manual_paused":
        return {"action": "skip", "reason": "manual_pause_protected", "goal_id": cp.get("goal_id")}

    if cp.get("status") in ("completed", "resumed", "running"):
        return {"action": "skip", "reason": f"already_{cp.get('status')}", "goal_id": cp.get("goal_id")}

    # Rule 5: Prevent infinite retries
    retries = int(cp.get("retry_count", 0))
    max_retries = int(cp.get("max_retries", MAX_RETRIES_DEFAULT))
    if retries >= max_retries:
        return {"action": "blocked", "reason": "max_retries_reached", "goal_id": cp.get("goal_id")}

    if isinstance(cp.get("retry_after"), (int, float)) and cp["retry_after"] > now:
        return {"action": "wait", "reason": "retry_backoff", "next_check_after": cp["retry_after"],
                "goal_id": cp.get("goal_id")}

    # Rule 3: Known reset time gate — do not probe or trigger before reset time
    resets = [
        float(t)
        for t in (cp.get("five_hour_reset_at"), cp.get("weekly_reset_at"))
        if isinstance(t, (int, float)) and float(t) > now
    ]
    if resets:
        return {
            "action": "wait",
            "reason": "before_known_reset_time",
            "next_check_after": max(resets),
            "goal_id": cp.get("goal_id"),
        }

    # Rule 2 & 3: Both 5-hour and weekly windows must allow execution; no overages/paid APIs
    q = evaluate_dual_window_quota(provider_state, model=model, now_ts=now)
    if not q["allowed"]:
        return {
            "action": "wait",
            "reason": q["reason"],
            "next_check_after": q["next_reset_at"],
            "goal_id": cp.get("goal_id"),
        }

    # Rule 5: Check central worktree lock conflicts before resuming
    raw_targets = list(cp.get("target_files") or ())
    targets = normalize(raw_targets) if raw_targets else []
    if targets:
        for claim in active_claims:
            scope = claim.get("scope") or []
            if paths_overlap(targets, scope):
                return {
                    "action": "wait",
                    "reason": f"lock_conflict:{claim.get('task') or claim.get('thread')}",
                    "goal_id": cp.get("goal_id"),
                }

    # Safe to resume: mark atomically before invoking callback to prevent duplicate launches
    cp["retry_count"] = retries + 1
    cp["status"] = "resumed"
    cp["resumed_at"] = now_iso()
    store.save(cp)

    try:
        callback_result = on_resume(cp) if on_resume is not None else {"triggered": True}
    except Exception as error:  # a failed start must stay retryable
        callback_result = {"triggered": False, "reason": f"resume_error:{type(error).__name__}"}
    if isinstance(callback_result, dict) and callback_result.get("triggered") is False:
        cp["status"] = "quota_paused"
        cp["retry_after"] = now + 300 * cp["retry_count"]
        cp["last_failure"] = callback_result.get("reason") or f"http_{callback_result.get('http_status')}"
        store.save(cp)
        return {"action": "retry_later", "reason": cp["last_failure"], "goal_id": cp.get("goal_id"),
                "retry_count": cp["retry_count"], "next_check_after": cp["retry_after"], "result": callback_result}
    return {
        "action": "resumed",
        "reason": q["reason"],
        "goal_id": cp.get("goal_id"),
        "retry_count": cp["retry_count"],
        "result": callback_result,
    }
