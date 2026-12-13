# SPDX-License-Identifier: Apache-2.0
"""Dedicated tests for P0 security hardening C6-C9 and P1 board audit alerts."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from egg.coordination import CoordinationBoard
from egg.git_guard import install_pre_commit_hook, verify_integration_gate, verify_staged_commit
from egg.holder_store import audit_holder_dir, load_protected_holder, save_protected_holder
from egg.writer_claims import Claims, normalize, paths_overlap

HIDE = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
        creationflags=HIDE,
    ).stdout.strip()


class SecurityC6ToC9Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.coord_dir = self.root / "coord"
        self.claims_dir = self.root / "claims"
        self.board = CoordinationBoard(self.coord_dir)
        self.board.register_agent("antigravity", "Antigravity", "UI/UX")
        self.board.register_agent("claude-code", "Claude Code", "Core")
        self.board.register_agent("codex", "Codex", "Reserved", status="reserved")

    def test_c6_reviewer_identity_binding_blocks_spoofing_and_allows_env_or_credential(self):
        self.board.create_task("c6-task", "Reviewer binding", "協同管理", owner="antigravity")
        lease = self.board.claim_task("c6-task", "antigravity")
        self.board.update_progress(
            "c6-task", "antigravity", status="review", token=lease["token"], fencing_token=lease["fencingToken"]
        )

        # Missing reviewer_token rejected
        with self.assertRaisesRegex(ValueError, "身分憑證"):
            self.board.submit_review("c6-task", "codex", "approved", "spoofed reviewer")

        # C6a: unauthorized caller cannot mint credentials for another agent
        with self.assertRaisesRegex(ValueError, "外部使用者授權"):
            self.board.issue_agent_credential("codex")
        with self.assertRaisesRegex(ValueError, "外部使用者授權"):
            self.board.issue_agent_credential("antigravity")

        with patch.dict(os.environ, {"EGG_OPERATOR_OVERRIDE_KEY": "op-secret-c6"}):
            agy_cred = self.board.issue_agent_credential("antigravity", user_auth="op-secret-c6", actor="user")
            claude_cred = self.board.issue_agent_credential("claude-code", user_auth="op-secret-c6", actor="user")

        # Default rotate=False prevents silent overwrite even with operator override
        with patch.dict(os.environ, {"EGG_OPERATOR_OVERRIDE_KEY": "op-secret-c6"}):
            with self.assertRaisesRegex(ValueError, "預設禁止覆蓋"):
                self.board.issue_agent_credential("claude-code", user_auth="op-secret-c6")

        # C6b: unauthorized rotation without current_token/user_auth rejected; real credential remains valid
        with self.assertRaisesRegex(ValueError, "外部使用者授權"):
            self.board.issue_agent_credential("claude-code", rotate=True)

        # Valid token for antigravity cannot impersonate codex
        with self.assertRaisesRegex(ValueError, "無效或未綁定|未綁定"):
            self.board.submit_review(
                "c6-task", "codex", "approved", "cross-agent token reuse", reviewer_token=agy_cred["agentToken"]
            )

        # Self-review rejected even with valid token
        with self.assertRaisesRegex(ValueError, "禁止自我審查"):
            self.board.submit_review(
                "c6-task", "antigravity", "approved", "self review", reviewer_token=agy_cred["agentToken"]
            )

        # Self-rotation with current_token succeeds and immediately invalidates old token against replay
        rotated = self.board.issue_agent_credential("claude-code", rotate=True, current_token=claude_cred["agentToken"], actor="claude-code")
        self.assertEqual(rotated["authMode"], "self_token")
        self.assertEqual(rotated["generation"], 2)
        with self.assertRaisesRegex(ValueError, "已輪替失效"):
            self.board.submit_review("c6-task", "claude-code", "comment", "replay old", reviewer_token=claude_cred["agentToken"])

        # Expired credential rejected on review and self-rotation
        with patch.dict(os.environ, {"EGG_OPERATOR_OVERRIDE_KEY": "op-secret-c6"}):
            exp_cred = self.board.issue_agent_credential("codex", rotate=True, user_auth="op-secret-c6", ttl_seconds=60)
        with sqlite3.connect(self.board.path) as db, db:
            db.execute("UPDATE agent_credentials SET expires_at=? WHERE agent_id=?", ("2020-01-01T00:00:00+00:00", "codex"))
        with self.assertRaisesRegex(ValueError, "逾期失效"):
            self.board.submit_review("c6-task", "codex", "comment", "expired", reviewer_token=exp_cred["agentToken"])

        # Env token accepted
        with patch.dict(os.environ, {"EGG_AGENT_TOKEN_CODEX": "codex-ci-secret-1"}):
            env_rev = self.board.submit_review(
                "c6-task", "codex", "comment", "checked via env token", reviewer_token="codex-ci-secret-1"
            )
        self.assertEqual(env_rev["auth_mode"], "env")

        # Bound DB credential accepted with newest rotated token
        cred_rev = self.board.submit_review(
            "c6-task", "claude-code", "approved", "verified", reviewer_token=rotated["agentToken"]
        )
        self.assertEqual(cred_rev["auth_mode"], "credential")

        # Revocation blocks replay and clears identityBound in snapshot
        revoked = self.board.revoke_agent_credential("claude-code", current_token=rotated["agentToken"], actor="claude-code")
        self.assertEqual(revoked["generation"], 3)
        with self.assertRaisesRegex(ValueError, "已撤銷"):
            self.board.submit_review("c6-task", "claude-code", "comment", "replay revoked", reviewer_token=rotated["agentToken"])
        snap = self.board.snapshot(claims_dir=self.claims_dir)
        claude_agent = next(a for a in snap["agents"] if a["agent_id"] == "claude-code")
        self.assertFalse(claude_agent["identityBound"])
        self.assertTrue(any(a["action"] == "revoke" and a["agent_id"] == "claude-code" for a in snap["credentialAudit"]))

        # E-env: after credential revocation, EGG_AGENT_TOKEN_<AGENT> fallback MUST also be rejected
        with patch.dict(os.environ, {"EGG_AGENT_TOKEN_CLAUDE_CODE": "claude-env-after-revoke"}):
            with self.assertRaisesRegex(ValueError, "已撤銷"):
                self.board.submit_review(
                    "c6-task", "claude-code", "comment", "env after revoke", reviewer_token="claude-env-after-revoke"
                )
            snap_after = self.board.snapshot(claims_dir=self.claims_dir)
            claude_revoked = next(a for a in snap_after["agents"] if a["agent_id"] == "claude-code")
            self.assertFalse(claude_revoked["identityBound"])

    def test_c6_legacy_unaudited_credentials_rejected_and_revoked_on_migration(self):
        self.board.create_task("c6-legacy", "Legacy unaudited check", "協同管理", owner="antigravity")
        lease = self.board.claim_task("c6-legacy", "antigravity")
        self.board.update_progress(
            "c6-legacy", "antigravity", status="review", token=lease["token"], fencing_token=lease["fencingToken"]
        )
        import hashlib
        with sqlite3.connect(self.board.path) as db, db:
            db.execute(
                "INSERT INTO agent_credentials(agent_id, token_hash, issued_at) VALUES(?,?,?)",
                ("codex", hashlib.sha256(b"legacy-forged-secret").hexdigest(), "2026-11-28T01:40:00+08:00"),
            )
        # Immediate rejection at verification even before board re-init
        with self.assertRaisesRegex(ValueError, "未經授權稽核之舊版憑證"):
            self.board.submit_review(
                "c6-legacy", "codex", "approved", "legacy use", reviewer_token="legacy-forged-secret"
            )
        # Re-opening CoordinationBoard migrates and revokes unaudited rows with audit entry
        migrated = CoordinationBoard(self.coord_dir)
        with self.assertRaisesRegex(ValueError, "已撤銷"):
            migrated.submit_review(
                "c6-legacy", "codex", "approved", "legacy after migration", reviewer_token="legacy-forged-secret"
            )
        snap = migrated.snapshot(claims_dir=self.claims_dir)
        codex_row = next(a for a in snap["agents"] if a["agent_id"] == "codex")
        self.assertFalse(codex_row["identityBound"])
        self.assertTrue(any(a["action"] == "migration_revoke_unaudited" and a["agent_id"] == "codex" for a in snap["credentialAudit"]))

    def test_c7_dpapi_holder_store_no_plaintext_and_legacy_audit(self):
        repo = self.root / "repo-c7"
        repo.mkdir()
        _git(repo, "init", "-q")
        (repo / "egg").mkdir()
        (repo / "egg" / "x.py").write_text("x=1\n", encoding="utf8")
        _git(repo, "add", ".")
        _git(repo, "-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-qm", "init")

        tree_root = Path(__file__).resolve().parents[1]
        env = dict(os.environ)
        env["EGG_CLAIMS_DIR"] = str(self.claims_dir)
        env["PYTHONPATH"] = str(tree_root)
        acq = subprocess.run(
            [sys.executable, "-m", "tools.claim_worktree", "acquire", "--tree", str(repo), "--thread", "ag:1", "--task", "c7-lock", "--files", "egg/x.py"],
            cwd=str(tree_root),
            env=env,
            capture_output=True,
            text=True,
            creationflags=HIDE,
        )
        self.assertEqual(acq.returncode, 0, acq.stderr + acq.stdout)

        holder_files = list((self.claims_dir / "holders").glob("*.json"))
        self.assertEqual(len(holder_files), 1)
        on_disk = json.loads(holder_files[0].read_text(encoding="utf8"))
        self.assertNotIn("token", on_disk)
        if sys.platform == "win32":
            self.assertEqual(on_disk.get("format"), "dpapi-v1")

        # Wrong binding fails decryption/validation
        with self.assertRaisesRegex(ValueError, "綁定驗證失敗|解密"):
            load_protected_holder(holder_files[0], purpose="writer-claim", binding="c7-lock|ag:WRONG|tree")

        # Other thread CLI release is denied
        bad_rel = subprocess.run(
            [sys.executable, "-m", "tools.claim_worktree", "release", "--tree", str(repo), "--thread", "ag:2", "--task", "c7-lock"],
            cwd=str(tree_root),
            env=env,
            capture_output=True,
            text=True,
            creationflags=HIDE,
        )
        self.assertNotEqual(bad_rel.returncode, 0)

        # Valid owner CLI release succeeds
        ok_rel = subprocess.run(
            [sys.executable, "-m", "tools.claim_worktree", "release", "--tree", str(repo), "--thread", "ag:1", "--task", "c7-lock"],
            cwd=str(tree_root),
            env=env,
            capture_output=True,
            text=True,
            creationflags=HIDE,
        )
        self.assertEqual(ok_rel.returncode, 0, ok_rel.stderr + ok_rel.stdout)

        # Legacy plaintext holder file remains readable for recovery AND is flagged by audit_holder_dir + snapshot
        legacy_file = (self.claims_dir / "holders") / (hashlib.sha256(b"release-legacy").hexdigest() + ".json")
        legacy_file.parent.mkdir(parents=True, exist_ok=True)
        legacy_file.write_text(json.dumps({"task": "release-legacy", "thread": "old", "token": "plain-tok"}), encoding="utf8")
        meta, tok, is_legacy = load_protected_holder(legacy_file, purpose="writer-claim", binding="anything")
        self.assertTrue(is_legacy)
        self.assertEqual(tok, "plain-tok")
        self.assertEqual(meta["task"], "release-legacy")
        audited = audit_holder_dir(self.claims_dir / "holders")
        self.assertEqual(len(audited), 1)
        self.assertEqual(audited[0]["format"], "legacy-plaintext")

        snap = self.board.snapshot(claims_dir=self.claims_dir)
        self.assertTrue(any(a["type"] == "legacy_plaintext_holder" for a in snap["securityAlerts"]))
        self.assertGreaterEqual(snap["statusSummary"]["manualAuthRequired"], 1)

        # Explicit DPAPI helper save/load sanity
        dpapi_file = self.root / "direct.json"
        save_protected_holder(dpapi_file, {"task": "t"}, "secret-99", purpose="coord-lease", binding="t|ag|dir")
        _, loaded_tok, loaded_legacy = load_protected_holder(dpapi_file, purpose="coord-lease", binding="t|ag|dir")
        self.assertFalse(loaded_legacy)
        self.assertEqual(loaded_tok, "secret-99")

    def test_c8_hierarchical_directory_normalization_and_reparse_point_conflicts(self):
        self.assertTrue(paths_overlap("egg", "egg/x.py"))
        self.assertTrue(paths_overlap("egg/x.py", "egg"))
        self.assertFalse(paths_overlap("egg", "egg_other/x.py"))
        self.assertEqual(normalize(["./EGG\\sub/"]), ["egg/sub"])

        repo = self.root / "repo-c8"
        repo.mkdir()
        _git(repo, "init", "-q")
        (repo / "egg" / "nested").mkdir(parents=True)
        (repo / "egg" / "x.py").write_text("x=1\n", encoding="utf8")
        (repo / "egg" / "nested" / "y.py").write_text("y=1\n", encoding="utf8")
        outside = self.root / "outside-secret"
        outside.mkdir()
        (outside / "p.py").write_text("p=1\n", encoding="utf8")
        _git(repo, "add", ".")
        _git(repo, "-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-qm", "init")
        other = self.root / "repo-c8-wt"
        _git(repo, "worktree", "add", "-q", str(other))

        claims = Claims(self.claims_dir)
        tok_dir = claims.acquire(repo, "t-1", "dir-claim", ["egg/"])
        # Child file in other worktree with backslash + uppercase + ./ prefix MUST conflict
        with self.assertRaisesRegex(ValueError, "dir-claim"):
            claims.acquire(other, "t-2", "child-claim", ["./EGG\\nested\\Y.PY"])
        claims.release("dir-claim", tok_dir)

        # Reverse order: child lock first, parent dir lock second MUST conflict
        tok_child = claims.acquire(repo, "t-1", "child-first", ["egg\\nested\\y.py"])
        with self.assertRaisesRegex(ValueError, "child-first"):
            claims.acquire(other, "t-2", "dir-second", ["egg"])
        claims.release("child-first", tok_child)

        # Reparse point / symlink canonicalization & escape check
        alias = repo / "egg_alias"
        escaped = repo / "escape_link"
        if sys.platform == "win32":
            subprocess.run(["cmd", "/c", "mklink", "/J", str(alias), str(repo / "egg")], check=True, creationflags=HIDE)
            subprocess.run(["cmd", "/c", "mklink", "/J", str(escaped), str(outside)], check=True, creationflags=HIDE)
        else:
            alias.symlink_to(repo / "egg", target_is_directory=True)
            escaped.symlink_to(outside, target_is_directory=True)

        # In-repo junction canonicalizes to include canonical 'egg/x.py'
        canon_paths = normalize(["egg_alias/x.py"], root=repo)
        self.assertIn("egg/x.py", canon_paths)

        # Out-of-repo junction/symlink MUST be rejected
        with self.assertRaisesRegex(ValueError, "超出專案"):
            normalize(["escape_link/p.py"], root=repo)

    def test_c9_pre_commit_hook_and_central_integration_gate_reject_bypassed_stale_commits(self):
        repo = self.root / "repo-c9"
        repo.mkdir()
        _git(repo, "init", "-q")
        (repo / "egg").mkdir()
        (repo / "egg" / "x.py").write_text("x=1\n", encoding="utf8")
        (repo / "web").mkdir()
        (repo / "web" / "app.js").write_text("console.log(1);\n", encoding="utf8")
        _git(repo, "add", ".")
        _git(repo, "-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-qm", "init")
        other = self.root / "repo-c9-wt"
        _git(repo, "worktree", "add", "-q", str(other))

        self.board.create_task("c9-task", "Hook and gate", "協同管理", owner="antigravity", scope=["web/app.js"])
        lease_a = self.board.claim_task("c9-task", "antigravity")

        hook_path = install_pre_commit_hook(repo, claims_dir=self.claims_dir, require_own_lock=True, python_exe=sys.executable)
        self.assertTrue(hook_path.is_file())

        claims = Claims(self.claims_dir)
        claims.acquire(other, "claude:1", "c9-other-lock", ["egg"])

        # Staging a file locked by another worktree fails check-staged AND git commit hook
        base_head = _git(repo, "rev-parse", "HEAD")
        (repo / "egg" / "x.py").write_text("x=2\n", encoding="utf8")
        _git(repo, "add", "egg/x.py")

        with patch.dict(os.environ, {"EGG_CLAIMS_DIR": str(self.claims_dir)}):
            staged_res = verify_staged_commit(repo, claims_dir=self.claims_dir, require_own_lock=True)
            self.assertFalse(staged_res["allowed"])
            self.assertIn("--no-verify", staged_res["limitation"])

        env = dict(os.environ)
        env["EGG_CLAIMS_DIR"] = str(self.claims_dir)
        hook_commit = subprocess.run(
            ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-m", "blocked"],
            env=env,
            capture_output=True,
            text=True,
            creationflags=HIDE,
        )
        self.assertNotEqual(hook_commit.returncode, 0)

        # Simulate developer/agent bypassing local hook via --no-verify after losing board lock
        self.board.release_task(
            "c9-task", "antigravity", status="open", token=lease_a["token"], fencing_token=lease_a["fencingToken"]
        )
        self.board.claim_task("c9-task", "claude-code")
        _git(repo, "-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "--no-verify", "-m", "bypassed")

        # Central integration gate catches conflict, wrong holder, superseded fencing token, AND out-of-scope file
        gate = verify_integration_gate(
            repo,
            base_head,
            "HEAD",
            claims_dir=self.claims_dir,
            board_dir=self.coord_dir,
            task_id="c9-task",
            expected_agent="antigravity",
            expected_fencing_token=lease_a["fencingToken"],
            expected_tree=repo,
        )
        self.assertFalse(gate["allowed"])
        joined = "\n".join(gate["violations"])
        self.assertIn("中央寫入鎖", joined)
        self.assertIn("鎖世代已變更", joined)
        self.assertIn("其他代理 claude-code", joined)
        self.assertIn("超出任務核准範圍", joined)

    def test_c9_pre_commit_hook_multi_worktree_and_pythonpath_isolation(self):
        repo = self.root / "repo-c9-multi"
        repo.mkdir()
        _git(repo, "init", "-q")
        for rel in ("egg/a.py", "egg/b.py", "web/app.js"):
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x=1\n", encoding="utf8")
        _git(repo, "add", ".")
        _git(repo, "-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-qm", "init")

        w1 = self.root / "wt-installer"
        w2 = self.root / "wt-other"
        _git(repo, "worktree", "add", "-q", "-b", "w1", str(w1))
        _git(repo, "worktree", "add", "-q", "-b", "w2", str(w2))

        hook = install_pre_commit_hook(w1, claims_dir=self.claims_dir, require_own_lock=False, python_exe=sys.executable)
        hook_text = hook.read_text(encoding="utf8")
        self.assertNotIn("--tree", hook_text)
        self.assertNotIn("PYTHONPATH=", hook_text)

        claims = Claims(self.claims_dir)
        tok1 = claims.acquire(w1, "agent-a:1", "lock-w1", ["egg/a.py"])
        tok2 = claims.acquire(w2, "agent-b:1", "lock-w2", ["web/app.js"])
        base_env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "EGG_CLAIMS_DIR")}

        def attempt(tree: Path, rel: str, label: str, *, extra_env: dict[str, str] | None = None) -> bool:
            (tree / rel).write_text(f"x={label}\n", encoding="utf8")
            run_env = {**base_env, **(extra_env or {})}
            subprocess.run(
                ["git", "-C", str(tree), "add", rel],
                env=run_env,
                capture_output=True,
                text=True,
                check=True,
                creationflags=HIDE,
            )
            res = subprocess.run(
                ["git", "-C", str(tree), "-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-m", label],
                env=run_env,
                capture_output=True,
                text=True,
                creationflags=HIDE,
            )
            blocked = res.returncode != 0
            if blocked:
                _git(tree, "reset", "-q", "HEAD", "--", rel)
                _git(tree, "checkout", "-q", "--", rel)
            return blocked

        # S1: installer worktree blocked when committing file locked by other worktree
        self.assertTrue(attempt(w1, "web/app.js", "s1"))
        # S2 (H1): other worktree blocked when committing file locked by installer worktree
        self.assertTrue(attempt(w2, "egg/a.py", "s2"))
        # S3: other worktree allowed to commit unlocked file
        self.assertFalse(attempt(w2, "egg/b.py", "s3"))
        # S4 (H1): other worktree unlocked commit allowed even while installer has conflicting staged change
        (w1 / "web/app.js").write_text("x=staged\n", encoding="utf8")
        _git(w1, "add", "web/app.js")
        self.assertFalse(attempt(w2, "egg/b.py", "s4"))
        _git(w1, "reset", "-q", "HEAD", "--", "web/app.js")
        _git(w1, "checkout", "-q", "--", "web/app.js")
        # S5 (H2): unlocked commit succeeds when caller shell already has PYTHONPATH set
        self.assertFalse(attempt(w1, "egg/b.py", "s5", extra_env={"PYTHONPATH": str(self.root)}))

        claims.release("lock-w1", tok1)
        claims.release("lock-w2", tok2)

    def test_c6_x6_quarantines_legacy_post_revoke_reviews_and_records_board_meta(self):
        self.board.create_task("x6-task", "Legacy cross-version quarantine", "協同管理", owner="antigravity")
        lease = self.board.claim_task("x6-task", "antigravity")
        self.board.update_progress(
            "x6-task", "antigravity", status="review", token=lease["token"], fencing_token=lease["fencingToken"]
        )
        with patch.dict(os.environ, {"EGG_OPERATOR_OVERRIDE_KEY": "op-secret-x6"}):
            claude_cred = self.board.issue_agent_credential("claude-code", user_auth="op-secret-x6", actor="user")
            codex_cred = self.board.issue_agent_credential("codex", user_auth="op-secret-x6", actor="user")

        ok_rev = self.board.submit_review(
            "x6-task", "claude-code", "comment", "valid audited review", reviewer_token=claude_cred["agentToken"]
        )
        self.assertGreaterEqual(int(ok_rev.get("credential_generation") or 0), 1)

        # Revoke codex credential, then simulate an un-upgraded legacy node (generation=0) inserting a review at/after revoke
        self.board.revoke_agent_credential("codex", current_token=codex_cred["agentToken"], actor="codex")
        with sqlite3.connect(self.board.path) as db, db:
            db.execute(
                """
                INSERT INTO reviews(task_id, reviewer, author, commit_sha, verdict, summary, checks, auth_mode, created_at)
                VALUES(?,?,?,?,?,?,?,?,?)
                """,
                ("x6-task", "codex", "antigravity", "", "approved", "legacy v5 unverified review", "[]", "credential", "2099-01-01T00:00:00+08:00"),
            )

        snap = self.board.snapshot(claims_dir=self.claims_dir)
        self.assertEqual(snap["boardMeta"].get("schema_version"), "2")
        self.assertEqual(snap["boardMeta"].get("min_writer_version"), "2")
        self.assertEqual(len(snap["reviews"]), 1)
        self.assertEqual(snap["reviews"][0]["reviewer"], "claude-code")
        self.assertTrue(snap["reviews"][0]["auditVerified"])
        self.assertEqual(snap["reviews"][0]["trustStatus"], "verified_credential")
        self.assertEqual(len(snap["quarantinedReviews"]), 1)
        self.assertEqual(snap["quarantinedReviews"][0]["reviewer"], "codex")
        self.assertEqual(snap["quarantinedReviews"][0]["trustStatus"], "quarantined_legacy_post_revoke")
        self.assertTrue(any(a["type"] == "unverified_legacy_review" for a in snap["securityAlerts"]))

    def test_c6_x8b_post_reauth_legacy_writer_not_quarantined_and_cli_user_auth_file(self):
        self.board.create_task("x8b-task", "V7 post-reauth compat and user-auth-file", "協同管理", owner="antigravity")
        lease = self.board.claim_task("x8b-task", "antigravity")
        self.board.update_progress(
            "x8b-task", "antigravity", status="review", token=lease["token"], fencing_token=lease["fencingToken"]
        )
        # Simulate prior unaudited legacy credential for claude-code -> migration revokes it
        with sqlite3.connect(self.board.path) as db, db:
            db.execute(
                "INSERT INTO agent_credentials(agent_id, token_hash, issued_at) VALUES(?,?,?)",
                ("claude-code", hashlib.sha256(b"old-claude-secret").hexdigest(), "2026-11-28T01:48:00+08:00"),
            )
        self.board = CoordinationBoard(self.coord_dir)

        key_file = self.root / "operator-override.key"
        key_file.write_text("op-secret-file-x8b\n", encoding="utf8")
        bad_key_file = self.coord_dir / "bad-override.key"
        bad_key_file.write_text("op-secret-file-x8b\n", encoding="utf8")

        tree_root = Path(__file__).resolve().parents[1]
        env = dict(os.environ)
        env["EGG_COORD_DIR"] = str(self.coord_dir)
        env["EGG_OPERATOR_OVERRIDE_FILE"] = str(key_file)
        env["PYTHONPATH"] = str(tree_root)

        # Reject auth file inside board directory
        bad_cli = subprocess.run(
            [sys.executable, "-m", "tools.coord", "issue-token", "--agent", "claude-code", "--rotate", "--actor", "user", "--user-auth-file", str(bad_key_file)],
            cwd=str(tree_root),
            env=env,
            capture_output=True,
            text=True,
            creationflags=HIDE,
        )
        self.assertNotEqual(bad_cli.returncode, 0)

        # Re-issue using --user-auth-file (secret never on command line, never in stdout)
        ok_cli = subprocess.run(
            [sys.executable, "-m", "tools.coord", "issue-token", "--agent", "claude-code", "--rotate", "--actor", "user", "--user-auth-file", str(key_file)],
            cwd=str(tree_root),
            env=env,
            capture_output=True,
            text=True,
            creationflags=HIDE,
        )
        self.assertEqual(ok_cli.returncode, 0, ok_cli.stderr + ok_cli.stdout)
        issued_json = json.loads(ok_cli.stdout)
        self.assertEqual(issued_json["authMode"], "operator_override")
        self.assertNotIn("agentToken", issued_json)
        self.assertNotIn("op-secret-file-x8b", ok_cli.stdout)

        # Simulate a V7-era writer posting a valid review with credential_generation=0 AFTER authorized re-issuance
        with sqlite3.connect(self.board.path) as db, db:
            db.execute(
                """
                INSERT INTO reviews(task_id, reviewer, author, commit_sha, verdict, summary, checks, auth_mode, created_at)
                VALUES(?,?,?,?,?,?,?,?,?)
                """,
                ("x8b-task", "claude-code", "antigravity", "", "comment", "legit v7 review after reauth", "[]", "credential", "2099-01-01T00:00:00+08:00"),
            )

        snap = self.board.snapshot(claims_dir=self.claims_dir)
        self.assertEqual(len(snap["reviews"]), 1)
        self.assertEqual(snap["reviews"][0]["trustStatus"], "legacy_writer_post_reauth")
        self.assertFalse(snap["reviews"][0]["auditVerified"])
        self.assertEqual(snap["quarantinedReviews"], [])

        # Revoke via --user-auth-file cleanly
        rev_cli = subprocess.run(
            [sys.executable, "-m", "tools.coord", "revoke-token", "--agent", "claude-code", "--actor", "user", "--user-auth-file", str(key_file)],
            cwd=str(tree_root),
            env=env,
            capture_output=True,
            text=True,
            creationflags=HIDE,
        )
        self.assertEqual(rev_cli.returncode, 0, rev_cli.stderr + rev_cli.stdout)


if __name__ == "__main__":
    unittest.main()
