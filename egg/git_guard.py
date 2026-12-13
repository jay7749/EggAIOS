# SPDX-License-Identifier: Apache-2.0
"""Verifiable Git hook protection and central integration gate for worktree lock and fencing enforcement."""
import json
import os
from pathlib import Path
import shlex
import sys
from typing import Any

from .coordination import CoordinationBoard, _check_reserved_conflicts
from .portfolio import git
from .writer_claims import Claims, identity, location as claims_location, normalize, paths_overlap

GIT_HOOK_LIMITATION_NOTE = (
    "Git Hook 限制說明：本機 pre-commit hook 可被 `--no-verify` 或直接檔案寫入繞過，"
    "不屬於作業系統層級強制隔離；最終權威檢查由中央整合閘門於合併前強制拒絕未授權或失鎖提交。"
)
MANAGED_HOOK_MARKER = "# EGG-AIOS-MANAGED-PRE-COMMIT"


def verify_staged_commit(
    repo_root: Path,
    *,
    claims_dir: Path | None = None,
    require_own_lock: bool = False,
) -> dict[str, Any]:
    """Check staged files against central writer claims for another tree collision or missing own lock."""
    root = Path(git(Path(repo_root), "rev-parse", "--show-toplevel")).resolve()
    repo, tree = identity(root)
    raw_staged = [line.strip() for line in git(root, "diff", "--cached", "--name-only").splitlines() if line.strip()]
    violations: list[str] = []
    normalized_staged: list[str] = []
    if raw_staged:
        try:
            normalized_staged = normalize(raw_staged, root=root)
        except ValueError as exc:
            violations.append(str(exc))

    claims = Claims(claims_dir or claims_location()).listing()
    repo_claims = [c for c in claims if os.path.normcase(str(c.get("repo", ""))) == repo]
    own_claims = [c for c in repo_claims if os.path.normcase(str(c.get("tree", ""))) == tree]
    other_claims = [c for c in repo_claims if os.path.normcase(str(c.get("tree", ""))) != tree]

    for rel in normalized_staged:
        for oc in other_claims:
            if any(paths_overlap(held, rel) for held in oc.get("scope", [])):
                violations.append(f"檔案被其他工作樹寫入鎖鎖定：{rel}（持有任務 {oc['task']}）")
        if require_own_lock:
            if not any(paths_overlap(held, rel) for mc in own_claims for held in mc.get("scope", [])):
                violations.append(f"檔案未取得本工作樹有效寫入鎖：{rel}")

    return {
        "allowed": not violations,
        "violations": violations,
        "stagedFiles": normalized_staged,
        "limitation": GIT_HOOK_LIMITATION_NOTE,
    }


def install_pre_commit_hook(
    repo_root: Path,
    *,
    claims_dir: Path | None = None,
    require_own_lock: bool = False,
    python_exe: str | None = None,
) -> Path:
    """Install a managed pre-commit hook invoking tools.git_lock_guard check-staged."""
    root = Path(repo_root).resolve()
    common_dir = Path(git(root, "rev-parse", "--path-format=absolute", "--git-common-dir")).resolve()
    hooks_dir = common_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"
    if hook_path.exists():
        existing = hook_path.read_text(encoding="utf-8", errors="ignore")
        if existing.strip() and MANAGED_HOOK_MARKER not in existing:
            raise ValueError(f"已存在非 EggAIOS 管理的 pre-commit hook：{hook_path}")

    py_cmd = Path(python_exe or sys.executable).as_posix()
    repo_src = Path(__file__).resolve().parents[1].as_posix()
    py_bootstrap = (
        f"import sys; sys.path.insert(0, {json.dumps(repo_src)}); "
        "from tools.git_lock_guard import main; main()"
    )
    args = [shlex.quote(py_cmd), "-c", shlex.quote(py_bootstrap), "check-staged"]
    if claims_dir is not None:
        args.extend(["--claims-dir", shlex.quote(Path(claims_dir).resolve().as_posix())])
    if require_own_lock:
        args.append("--require-lock")

    script = f"#!/bin/sh\n{MANAGED_HOOK_MARKER}\nexec {' '.join(args)}\n"
    hook_path.write_text(script, encoding="utf-8", newline="\n")
    try:
        os.chmod(hook_path, 0o755)
    except OSError:
        pass
    return hook_path


def verify_integration_gate(
    repo_root: Path,
    base_ref: str,
    head_ref: str,
    *,
    claims_dir: Path | None = None,
    board_dir: Path | None = None,
    task_id: str | None = None,
    expected_agent: str | None = None,
    expected_fencing_token: int | None = None,
    expected_tree: Path | None = None,
) -> dict[str, Any]:
    """Central integration gate rejecting commits bypassing locks, zones, scopes, or superseded fencing tokens."""
    root = Path(repo_root)
    repo, default_tree = identity(root)
    target_tree = os.path.normcase(str(Path(expected_tree).resolve())) if expected_tree else default_tree

    raw_changed = [
        line.strip() for line in git(root, "diff", "--name-only", f"{base_ref}..{head_ref}").splitlines() if line.strip()
    ]
    violations: list[str] = []
    changed: list[str] = []
    if raw_changed:
        try:
            changed = normalize(raw_changed, root=root)
        except ValueError as exc:
            violations.append(str(exc))

    # 1. Check active central writer claims
    claims = Claims(claims_dir or claims_location()).listing()
    repo_claims = [c for c in claims if os.path.normcase(str(c.get("repo", ""))) == repo]
    for rel in changed:
        for claim in repo_claims:
            claim_tree = os.path.normcase(str(claim.get("tree", "")))
            if task_id and claim.get("task") == task_id and claim_tree == target_tree:
                continue
            if claim_tree != target_tree and any(paths_overlap(held, rel) for held in claim.get("scope", [])):
                violations.append(f"提交檔案衝突中央寫入鎖：{rel}（持有任務 {claim['task']}）")

    # 2. Check reserved zones when expected_agent is supplied
    if expected_agent and changed:
        violations.extend(_check_reserved_conflicts(expected_agent, changed))

    # 3. Check coordination board task lease / fencing generation / scope
    if board_dir is not None and task_id:
        board = CoordinationBoard(board_dir)
        snap = board.snapshot(claims_dir=claims_dir)
        task_row = next((t for t in snap["tasks"] if t["id"] == task_id), None)
        if not task_row:
            violations.append(f"中央看板找不到任務：{task_id}")
        else:
            current_gen = int(task_row.get("fencing_token") or 0)
            if expected_fencing_token is not None and current_gen != int(expected_fencing_token):
                violations.append(
                    f"鎖世代已變更（預期 #{expected_fencing_token}，現為 #{current_gen}），拒絕失鎖後的過期提交"
                )
            holder = task_row.get("claimed_by")
            if expected_agent and holder and holder != expected_agent:
                violations.append(f"任務鎖已由其他代理 {holder} 持有，拒絕未授權提交")
            task_scope = normalize(task_row["scope"]) if task_row.get("scope") else []
            if task_scope and "*" not in task_scope:
                for rel in changed:
                    if not any(paths_overlap(allowed, rel) for allowed in task_scope):
                        violations.append(f"提交檔案超出任務核准範圍：{rel}")

    return {
        "allowed": not violations,
        "violations": violations,
        "changedFiles": changed,
        "base": base_ref,
        "head": head_ref,
        "limitation": GIT_HOOK_LIMITATION_NOTE,
    }
