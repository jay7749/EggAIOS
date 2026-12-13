# SPDX-License-Identifier: Apache-2.0
"""CLI for the shared multi-AI coordination board, locks, heartbeats, ports, reviews, and handoffs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

from egg.coordination import CoordinationBoard, MIN_STALE_SECONDS
from egg.holder_store import load_protected_holder, save_protected_holder


SEED_AGENTS = [
    {"agent_id": "claude-code", "display_name": "Claude Code", "role": "example role: core engine", "worktree": ".local/wt-claude-code",
     "branch": "agent/claude-code", "port_range": "8870-8879", "test_db": ".local/state-claude-code/egg.db", "status": "active",
     "current_task": None, "note": "example seed - edit freely"},
    {"agent_id": "antigravity", "display_name": "Antigravity", "role": "example role: UI and browser checks", "worktree": ".local/wt-antigravity",
     "branch": "agent/antigravity", "port_range": "8860-8869", "test_db": ".local/state-antigravity/egg.db", "status": "active",
     "current_task": None, "note": "example seed - edit freely"},
    {"agent_id": "codex", "display_name": "Codex", "role": "example role: packaging and regression review", "worktree": ".local/wt-codex",
     "branch": "agent/codex", "port_range": "8880-8889", "test_db": ".local/state-codex/egg.db", "status": "reserved",
     "current_task": None, "note": "example seed - edit freely"},
]

SEED_PORTS = [
    (8860, "antigravity", "isolated dev/test port"),
    (8870, "claude-code", "isolated dev/test port"),
    (8880, "codex", "isolated dev/test port"),
]

SEED_TASKS = [
    {"task_id": "example-task-1", "title": "Example: implement feature X", "module": "example", "owner": "claude-code", "priority": "P1",
     "scope": ["src/feature_x.py", "tests/test_feature_x.py"], "progress_note": "demo task created by init-seed"},
    {"task_id": "example-task-2", "title": "Example: update docs for feature X", "module": "docs", "owner": "codex", "priority": "P2",
     "scope": ["docs/feature_x.md"], "progress_note": "demo task created by init-seed"},
]



def seed_board(board: CoordinationBoard) -> dict:
    for agent in SEED_AGENTS:
        board.register_agent(**agent)
    for port, owner, purpose in SEED_PORTS:
        try:
            board.lease_port(port, owner, purpose)
        except ValueError:
            pass
    for spec in SEED_TASKS:
        board.create_task(**spec, exist_ok=True)
    snap = board.snapshot()
    if not snap["handoffs"]:
        board.record_handoff(
            from_agent="antigravity",
            to_agent="claude-code",
            task_id="agy-collab-board",
            worktree=r"C:\Users\User\.gemini\antigravity\worktrees\EggAIOS\antigravity_dual_ai_collab",
            branch="agy/collab-board",
            head="d20bff3a6fe4eac9d1bed116770861023a840b7d",
            summary="完成 rc112 (d20bff3) 協同開發基準確認、檔案保留區劃分、Port 分配與雙 AI 共用任務看板初始化。",
            next_steps="Claude Code 於 wt-claude-core (claude/core-reliability) 繼續任務生命週期與 CLI 閃爍修復；Antigravity 完成協同管理介面實機驗收後接續 EggSkill / EggChat Live。",
            blockers="Codex 額度已達上限且為預留第三代理；付費 API 與正式部署依規則維持停用。",
            verification={"baseline": "0.1.6-rc.112", "commit": "d20bff3a6fe4eac9d1bed116770861023a840b7d"},
        )
    return board.snapshot()


def _holder_path(board: CoordinationBoard, task_id: str) -> Path:
    holder_dir = board.directory / "holders"
    holder_dir.mkdir(parents=True, exist_ok=True)
    return holder_dir / f"{hashlib.sha256(task_id.encode()).hexdigest()}.json"


def _agent_cred_path(board: CoordinationBoard, agent_id: str) -> Path:
    holder_dir = board.directory / "holders"
    holder_dir.mkdir(parents=True, exist_ok=True)
    return holder_dir / f"agent-{hashlib.sha256(agent_id.encode()).hexdigest()[:24]}.json"


def _resolve_lease(
    board: CoordinationBoard,
    task_id: str | None,
    agent_id: str | None,
    token: str | None,
    fencing_token: int | None,
):
    if not task_id:
        return token, fencing_token
    if token is not None and fencing_token is not None:
        return token, fencing_token
    path = _holder_path(board, task_id)
    if path.is_file():
        binding = f"{task_id}|{agent_id or ''}|{os.path.normcase(str(board.directory.resolve()))}"
        saved, resolved_token, _legacy = load_protected_holder(path, purpose="coord-lease", binding=binding)
        return token or resolved_token, fencing_token if fencing_token is not None else saved.get("fencingToken")
    return token, fencing_token


def _resolve_reviewer_token(board: CoordinationBoard, agent_id: str, explicit: str | None) -> str | None:
    if explicit:
        return explicit
    suffix = re.sub(r"[^A-Z0-9]+", "_", (agent_id or "").upper()).strip("_")
    env_tok = os.environ.get(f"EGG_AGENT_TOKEN_{suffix}", "").strip() if suffix else ""
    if env_tok:
        return env_tok
    path = _agent_cred_path(board, agent_id)
    if path.is_file():
        binding = f"{agent_id}|{os.path.normcase(str(board.directory.resolve()))}"
        _meta, tok, _legacy = load_protected_holder(path, purpose="agent-identity", binding=binding)
        return tok
    return None


def _resolve_user_auth(explicit: str | None, auth_file: Path | None, board: CoordinationBoard) -> str | None:
    if explicit is not None and explicit != "":
        return explicit
    if auth_file is not None:
        key_path = Path(auth_file).resolve()
        board_dir = board.directory.resolve()
        if key_path == board_dir or board_dir in key_path.parents:
            raise SystemExit("使用者授權憑證檔不得置於共用看板目錄內")
        if not key_path.is_file():
            raise SystemExit(f"找不到使用者授權憑證檔：{key_path}")
        return key_path.read_text(encoding="utf8").strip()
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description="EggAIOS multi-AI coordination board CLI")
    parser.add_argument("--dir", type=Path, default=None, help="Override coordination directory")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status")
    sub.add_parser("init-seed")

    hb = sub.add_parser("heartbeat")
    hb.add_argument("--agent", required=True)
    hb.add_argument("--status", default="active")
    hb.add_argument("--task", default=None)
    hb.add_argument("--note", default=None)
    hb.add_argument("--progress-note", default=None)
    hb.add_argument("--checkpoint", default=None)
    hb.add_argument("--worktree", default=None)
    hb.add_argument("--branch", default=None)
    hb.add_argument("--token", default=None)
    hb.add_argument("--fencing-token", type=int, default=None)

    ct = sub.add_parser("create-task")
    ct.add_argument("--id", required=True)
    ct.add_argument("--title", required=True)
    ct.add_argument("--module", required=True)
    ct.add_argument("--owner", default=None)
    ct.add_argument("--priority", default="P1")
    ct.add_argument("--scope", nargs="*", default=[])
    ct.add_argument("--depends", nargs="*", default=[])
    ct.add_argument("--note", default="")

    cl = sub.add_parser("claim")
    cl.add_argument("--id", required=True)
    cl.add_argument("--agent", required=True)
    cl.add_argument("--scope", nargs="*", default=None)

    pr = sub.add_parser("progress")
    pr.add_argument("--id", required=True)
    pr.add_argument("--agent", required=True)
    pr.add_argument("--status", default=None)
    pr.add_argument("--note", default=None)
    pr.add_argument("--checkpoint", default=None)
    pr.add_argument("--token", default=None)
    pr.add_argument("--fencing-token", type=int, default=None)

    rl = sub.add_parser("release")
    rl.add_argument("--id", required=True)
    rl.add_argument("--agent", required=True)
    rl.add_argument("--status", default="open")
    rl.add_argument("--note", default="")
    rl.add_argument("--token", default=None)
    rl.add_argument("--fencing-token", type=int, default=None)

    qh = sub.add_parser("quota-handoff")
    qh.add_argument("--id", required=True)
    qh.add_argument("--agent", required=True)
    qh.add_argument("--reason", required=True)
    qh.add_argument("--to", dest="to_agent", default="claude-code")
    qh.add_argument("--checkpoint", default="")
    qh.add_argument("--next", dest="next_steps", default="")
    qh.add_argument("--token", default=None)
    qh.add_argument("--fencing-token", type=int, default=None)

    rc = sub.add_parser("recover")
    rc.add_argument("--id", required=True)
    rc.add_argument("--operator", required=True)
    rc.add_argument("--reason", required=True)
    rc.add_argument("--stale-seconds", type=int, default=1800)

    it = sub.add_parser("issue-token")
    it.add_argument("--agent", required=True)
    it.add_argument("--rotate", action="store_true")
    it.add_argument("--user-auth", default=None)
    it.add_argument("--user-auth-file", type=Path, default=None)
    it.add_argument("--current-token", default=None)
    it.add_argument("--ttl-seconds", type=int, default=None)
    it.add_argument("--actor", default="cli-operator")
    it.add_argument("--print-token", action="store_true")

    rt = sub.add_parser("revoke-token")
    rt.add_argument("--agent", required=True)
    rt.add_argument("--user-auth", default=None)
    rt.add_argument("--user-auth-file", type=Path, default=None)
    rt.add_argument("--current-token", default=None)
    rt.add_argument("--actor", default="cli-operator")

    rv = sub.add_parser("review")
    rv.add_argument("--id", required=True)
    rv.add_argument("--reviewer", required=True)
    rv.add_argument("--verdict", required=True, choices=["approved", "changes_requested", "comment"])
    rv.add_argument("--summary", required=True)
    rv.add_argument("--commit", default="")
    rv.add_argument("--checks", nargs="*", default=[])
    rv.add_argument("--reviewer-token", default=None)

    ho = sub.add_parser("handoff")
    ho.add_argument("--from", dest="from_agent", required=True)
    ho.add_argument("--to", dest="to_agent", required=True)
    ho.add_argument("--summary", required=True)
    ho.add_argument("--next", dest="next_steps", default="")
    ho.add_argument("--blockers", default="")
    ho.add_argument("--task", default=None)
    ho.add_argument("--worktree", default="")
    ho.add_argument("--branch", default="")
    ho.add_argument("--head", default="")

    lp = sub.add_parser("lease-port")
    lp.add_argument("--port", type=int, required=True)
    lp.add_argument("--agent", required=True)
    lp.add_argument("--purpose", required=True)

    rp = sub.add_parser("release-port")
    rp.add_argument("--port", type=int, required=True)
    rp.add_argument("--agent", required=True)

    args = parser.parse_args(argv)
    board = CoordinationBoard(args.dir)

    if args.cmd == "status":
        out = board.snapshot()
    elif args.cmd == "init-seed":
        out = seed_board(board)
    elif args.cmd == "heartbeat":
        tok, gen = _resolve_lease(board, args.task, args.agent, args.token, args.fencing_token)
        out = board.heartbeat(
            args.agent,
            status=args.status,
            current_task=args.task,
            note=args.note,
            task_id=args.task,
            progress_note=args.progress_note,
            checkpoint=args.checkpoint,
            worktree=args.worktree,
            branch=args.branch,
            token=tok,
            fencing_token=gen,
        )
    elif args.cmd == "create-task":
        out = board.create_task(
            args.id,
            args.title,
            args.module,
            owner=args.owner,
            priority=args.priority,
            scope=args.scope,
            depends=args.depends,
            progress_note=args.note,
        )
    elif args.cmd == "claim":
        out = board.claim_task(args.id, args.agent, scope=args.scope)
        save_protected_holder(
            _holder_path(board, args.id),
            {"task": out["task"], "agent": out["agent"], "fencingToken": out["fencingToken"], "claimedAt": out["claimedAt"]},
            out["token"],
            purpose="coord-lease",
            binding=f"{out['task']}|{out['agent']}|{os.path.normcase(str(board.directory.resolve()))}",
        )
    elif args.cmd == "progress":
        tok, gen = _resolve_lease(board, args.id, args.agent, args.token, args.fencing_token)
        out = board.update_progress(
            args.id,
            args.agent,
            status=args.status,
            progress_note=args.note,
            checkpoint=args.checkpoint,
            token=tok,
            fencing_token=gen,
        )
    elif args.cmd == "release":
        tok, gen = _resolve_lease(board, args.id, args.agent, args.token, args.fencing_token)
        out = board.release_task(args.id, args.agent, status=args.status, note=args.note, token=tok, fencing_token=gen)
        hp = _holder_path(board, args.id)
        if hp.is_file():
            hp.unlink()
    elif args.cmd == "quota-handoff":
        tok, gen = _resolve_lease(board, args.id, args.agent, args.token, args.fencing_token)
        out = board.quota_handoff(
            args.id,
            args.agent,
            args.reason,
            checkpoint=args.checkpoint,
            next_steps=args.next_steps,
            to_agent=args.to_agent,
            token=tok,
            fencing_token=gen,
        )
        hp = _holder_path(board, args.id)
        if hp.is_file():
            hp.unlink()
    elif args.cmd == "recover":
        if args.stale_seconds < MIN_STALE_SECONDS:
            raise SystemExit(f"stale-seconds 下限為 {MIN_STALE_SECONDS} 秒")
        out = board.recover_task(
            args.id,
            args.operator,
            args.reason,
            stale_seconds=args.stale_seconds,
            force=False,
        )
        hp = _holder_path(board, args.id)
        if hp.is_file():
            hp.unlink()
    elif args.cmd == "issue-token":
        user_auth = _resolve_user_auth(args.user_auth, args.user_auth_file, board)
        cur_tok = args.current_token
        if cur_tok is None and args.rotate and not user_auth:
            cred_path = _agent_cred_path(board, args.agent)
            if cred_path.is_file():
                _meta, cur_tok, _legacy = load_protected_holder(
                    cred_path,
                    purpose="agent-identity",
                    binding=f"{args.agent}|{os.path.normcase(str(board.directory.resolve()))}",
                )
        issued = board.issue_agent_credential(
            args.agent,
            rotate=bool(args.rotate),
            current_token=cur_tok,
            user_auth=user_auth,
            actor=args.actor,
            ttl_seconds=args.ttl_seconds,
        )
        save_protected_holder(
            _agent_cred_path(board, issued["agent"]),
            {"agent": issued["agent"], "issuedAt": issued["issuedAt"], "generation": issued["generation"]},
            issued["agentToken"],
            purpose="agent-identity",
            binding=f"{issued['agent']}|{os.path.normcase(str(board.directory.resolve()))}",
        )
        out = issued if args.print_token else {k: v for k, v in issued.items() if k != "agentToken"}
    elif args.cmd == "revoke-token":
        user_auth = _resolve_user_auth(args.user_auth, args.user_auth_file, board)
        cur_tok = args.current_token
        cred_path = _agent_cred_path(board, args.agent)
        if cur_tok is None and not user_auth and cred_path.is_file():
            _meta, cur_tok, _legacy = load_protected_holder(
                cred_path,
                purpose="agent-identity",
                binding=f"{args.agent}|{os.path.normcase(str(board.directory.resolve()))}",
            )
        out = board.revoke_agent_credential(
            args.agent,
            current_token=cur_tok,
            user_auth=user_auth,
            actor=args.actor,
        )
        if cred_path.is_file():
            cred_path.unlink()
    elif args.cmd == "review":
        rev_tok = _resolve_reviewer_token(board, args.reviewer, args.reviewer_token)
        out = board.submit_review(
            args.id,
            args.reviewer,
            args.verdict,
            args.summary,
            commit_sha=args.commit,
            checks=args.checks,
            reviewer_token=rev_tok,
        )
    elif args.cmd == "handoff":
        out = board.record_handoff(
            args.from_agent,
            args.to_agent,
            args.summary,
            next_steps=args.next_steps,
            blockers=args.blockers,
            task_id=args.task,
            worktree=args.worktree,
            branch=args.branch,
            head=args.head,
        )
    elif args.cmd == "lease-port":
        out = board.lease_port(args.port, args.agent, args.purpose)
    elif args.cmd == "release-port":
        out = board.release_port(args.port, args.agent)
    else:
        raise SystemExit(2)

    sys.stdout.buffer.write((json.dumps(out, ensure_ascii=False, indent=2) + "\n").encode("utf8"))


if __name__ == "__main__":
    main()
