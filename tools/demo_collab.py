# SPDX-License-Identifier: Apache-2.0
"""Self-contained demo of the coordination board: claim -> progress -> cross-review -> handoff.

Runs entirely in a temporary directory with a throw-away operator key. No AI CLI, network or account is used,
so it proves the *coordination layer* only (not a live three-AI run).
"""
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def coord(env, *args, expect_ok=True):
    run = subprocess.run([sys.executable, "-m", "tools.coord", *args], cwd=ROOT, env=env, capture_output=True,
                         encoding="utf8", errors="replace", timeout=60)
    ok = run.returncode == 0
    label = "OK  " if ok else "DENY"
    shown = ["***" if args[i - 1] == "--user-auth" else a for i, a in enumerate(args)]
    print(f"[{label}] coord {' '.join(shown)[:110]}")
    if ok != expect_ok:
        print(run.stdout[-800:], run.stderr[-800:])
        raise SystemExit(f"unexpected result for: {shown}")
    return json.loads(run.stdout) if ok and run.stdout.strip().startswith(("{", "[")) else run.stdout


def main():
    with tempfile.TemporaryDirectory(prefix="eggaios-demo-") as tmp:
        env = {**os.environ, "EGG_COORD_DIR": str(Path(tmp) / "coord"), "PYTHONIOENCODING": "utf-8"}
        for k in [k for k in env if k.upper().startswith("GIT_")]:
            del env[k]
        key = secrets.token_urlsafe(24)  # throw-away operator key, never stored
        env["EGG_OPERATOR_OVERRIDE_KEY"] = key
        coord(env, "init-seed")
        for agent in ("claude-code", "codex"):
            out = coord(env, "issue-token", "--agent", agent, "--user-auth", key)  # credential is stored protected, never printed
            assert out.get("generation") == 1, out
        coord(env, "issue-token", "--agent", "codex", "--user-auth", "wrong-key", expect_ok=False)  # wrong key refused
        coord(env, "claim", "--id", "example-task-1", "--agent", "claude-code")
        coord(env, "claim", "--id", "example-task-1", "--agent", "codex", expect_ok=False)  # second writer is refused
        coord(env, "progress", "--id", "example-task-1", "--agent", "claude-code", "--status", "review",
              "--note", "implementation ready for cross review")
        coord(env, "review", "--id", "example-task-1", "--reviewer", "claude-code", "--verdict", "approved",
              "--summary", "self review", expect_ok=False)  # no self-review
        coord(env, "review", "--id", "example-task-1", "--reviewer", "codex", "--verdict", "approved",
              "--summary", "looks good", "--checks", "unit-tests:pass")
        coord(env, "handoff", "--from", "claude-code", "--to", "codex", "--summary", "task reviewed",
              "--next", "package the release", "--task", "example-task-1")
        status = coord(env, "status")
        tasks = {t.get("id") or t.get("taskId") or t.get("task_id"): t.get("status") for t in status.get("tasks", [])} if isinstance(status, dict) else {}
        print("task states:", tasks)
        assert tasks.get("example-task-1") == "done" and tasks.get("example-task-2") == "open", tasks
    print("DEMO PASSED: exclusive claim, cross-review (no self-review), operator-key check and handoff all enforced.")


if __name__ == "__main__":
    main()
