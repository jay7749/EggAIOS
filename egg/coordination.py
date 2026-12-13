# SPDX-License-Identifier: Apache-2.0
"""Multi-AI collaborative task board, heartbeat, lock protection, port leases, cross-review, and handoffs."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
from typing import Any

from fastapi import APIRouter

from .holder_store import audit_holder_dir
from .portfolio import git
from .storage import encoded, now
from .writer_claims import Claims, legacy_local_claims, location as claims_location, normalize as normalize_claims_paths, paths_overlap

TASK_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{2,80}$")
AGENT_ID_RE = re.compile(r"^[a-z0-9._-]{2,40}$")
VALID_STATUSES = {"open", "claimed", "in_progress", "review", "blocked", "done", "failed"}
VALID_VERDICTS = {"approved", "changes_requested", "comment"}
VALID_AGENT_STATUSES = {"active", "idle", "paused", "offline", "reserved"}
DEDICATED_PORT_MIN = 8830
DEDICATED_PORT_MAX = 8999
MIN_STALE_SECONDS = 600
BOARD_SCHEMA_VERSION = 2
SECURITY_BOUNDARY_NOTE = (
    "安全邊界說明：應用程式工作鎖、fencing token、代理身分憑證、Windows DPAPI 憑證加密與本機 Git Hook "
    "僅保護受控寫入介面與降低離線／跨帳號暴露風險，不等同於作業系統層級隔離，亦無法隔離同一 Windows 使用者帳號下執行的其他程序。"
)

RESERVED_ZONES = {
    "claude-code": {
        "displayName": "Claude Code",
        "files": [],
        "domains": ["agent A: configure in your own coordination board"],
        "portRange": "8870-8879",
        "worktreeHint": ".local/wt-claude-code",
    },
    "antigravity": {
        "displayName": "Antigravity",
        "files": [],
        "domains": ["agent B: configure in your own coordination board"],
        "portRange": "8860-8869",
        "worktreeHint": ".local/wt-antigravity",
    },
    "codex": {
        "displayName": "Codex",
        "files": [],
        "domains": ["agent C: configure in your own coordination board"],
        "portRange": "8880-8889",
        "worktreeHint": ".local/wt-codex",
    },
}


def coord_location() -> Path:
    """Resolve the shared coordination directory across Git worktrees."""
    if os.environ.get("EGG_COORD_DIR"):
        return Path(os.environ["EGG_COORD_DIR"])
    root = Path(__file__).resolve().parents[1]
    try:
        common = Path(git(root, "rev-parse", "--path-format=absolute", "--git-common-dir")).resolve()
        if common.name.casefold() == ".git":
            return common.parent / ".local" / "coordination"
    except (OSError, ValueError, RuntimeError):
        pass
    return (root.parent if root.parent.name == ".local" else root / ".local") / "coordination"


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _clean_list(items: Any) -> list[str]:
    if items is None:
        return []
    if isinstance(items, str):
        items = [line.strip() for line in re.split(r"[\r\n,]+", items) if line.strip()]
    if not isinstance(items, (list, tuple)):
        raise ValueError("清單欄位格式不正確")
    cleaned: list[str] = []
    for item in items:
        s = str(item).strip()
        if s and s not in cleaned:
            cleaned.append(s)
    return cleaned


def _validate_agent_id(agent_id: str) -> str:
    value = (agent_id or "").strip().lower()
    if not AGENT_ID_RE.fullmatch(value):
        raise ValueError("代理 ID 格式無效（僅限 2–40 字元小寫英數、._-）")
    return value


def _validate_task_id(task_id: str) -> str:
    value = (task_id or "").strip()
    if not TASK_ID_RE.fullmatch(value):
        raise ValueError("任務 ID 格式無效（僅限 2–80 字元英數、._-）")
    return value


def _inspect_worktree(worktree_path: str) -> dict[str, Any]:
    raw = (worktree_path or "").strip()
    if not raw:
        return {"exists": False, "head": None, "branch": None, "dirty": None}
    path = Path(raw)
    if not path.is_dir():
        return {"exists": False, "head": None, "branch": None, "dirty": None}
    try:
        head = git(path, "rev-parse", "--short", "HEAD")
        branch = git(path, "branch", "--show-current")
        status_lines = [line for line in git(path, "status", "--short").splitlines() if line.strip()]
        return {"exists": True, "head": head, "branch": branch, "dirty": len(status_lines)}
    except (OSError, ValueError, RuntimeError):
        return {"exists": True, "head": None, "branch": None, "dirty": None}


def _normalize_scope_entries(scope: list[str]) -> list[str]:
    if not scope:
        return []
    try:
        return normalize_claims_paths(scope)
    except ValueError:
        cleaned = []
        for s in scope:
            item = str(s).replace("\\", "/")
            while item.startswith("./"):
                item = item[2:]
            if len(item) > 1:
                item = item.rstrip("/")
            cleaned.append(item.casefold())
        return cleaned


def _agent_env_token(agent_id: str) -> str:
    suffix = re.sub(r"[^A-Z0-9]+", "_", (agent_id or "").upper()).strip("_")
    return os.environ.get(f"EGG_AGENT_TOKEN_{suffix}", "").strip() if suffix else ""


def _check_reserved_conflicts(owner: str | None, scope: list[str]) -> list[str]:
    normalized = _normalize_scope_entries(scope)
    warnings: list[str] = []
    for zone_agent, zone in RESERVED_ZONES.items():
        if owner and owner == zone_agent:
            continue
        reserved = [(f, f.casefold()) for f in zone["files"]]
        overlap = [orig for orig, res_norm in reserved if any(paths_overlap(res_norm, s) for s in normalized)]
        if overlap:
            warnings.append(f"{zone_agent} 保留檔案衝突：{', '.join(sorted(set(overlap)))}")
    return warnings


class CoordinationBoard:
    """SQLite-backed multi-AI coordination board shared across isolated worktrees."""

    def __init__(self, directory: Path | None = None):
        self.directory = Path(directory) if directory else coord_location()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / "board.sqlite3"
        with closing(sqlite3.connect(self.path, timeout=10)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS agents (
                    agent_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    worktree TEXT NOT NULL DEFAULT '',
                    branch TEXT NOT NULL DEFAULT '',
                    port_range TEXT NOT NULL DEFAULT '',
                    test_db TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'active',
                    current_task TEXT,
                    note TEXT NOT NULL DEFAULT '',
                    heartbeat_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tasks (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    module TEXT NOT NULL,
                    owner TEXT,
                    status TEXT NOT NULL,
                    priority TEXT NOT NULL DEFAULT 'P1',
                    scope TEXT NOT NULL DEFAULT '[]',
                    depends TEXT NOT NULL DEFAULT '[]',
                    progress_note TEXT NOT NULL DEFAULT '',
                    checkpoint TEXT NOT NULL DEFAULT '',
                    claimed_by TEXT,
                    claim_token_hash TEXT,
                    fencing_token INTEGER NOT NULL DEFAULT 0,
                    heartbeat_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS protected_writes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL,
                    fencing_token INTEGER NOT NULL,
                    agent_id TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS reviews (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL,
                    reviewer TEXT NOT NULL,
                    author TEXT NOT NULL,
                    commit_sha TEXT NOT NULL DEFAULT '',
                    verdict TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    checks TEXT NOT NULL DEFAULT '[]',
                    auth_mode TEXT NOT NULL DEFAULT 'legacy',
                    credential_generation INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS board_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_credentials (
                    agent_id TEXT PRIMARY KEY,
                    token_hash TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    generation INTEGER NOT NULL DEFAULT 1,
                    revoked_at TEXT,
                    expires_at TEXT
                );
                CREATE TABLE IF NOT EXISTS credential_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    auth_mode TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS handoffs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    from_agent TEXT NOT NULL,
                    to_agent TEXT NOT NULL,
                    task_id TEXT,
                    worktree TEXT NOT NULL DEFAULT '',
                    branch TEXT NOT NULL DEFAULT '',
                    head TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL,
                    next_steps TEXT NOT NULL DEFAULT '',
                    blockers TEXT NOT NULL DEFAULT '',
                    verification TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS port_leases (
                    port INTEGER PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    leased_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS task_contributors (
                    task_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    first_claimed_at TEXT NOT NULL,
                    PRIMARY KEY(task_id, agent_id)
                );
                """
            )
            cols = {r[1] for r in db.execute("PRAGMA table_info(tasks)").fetchall()}
            if "fencing_token" not in cols:
                db.execute("ALTER TABLE tasks ADD COLUMN fencing_token INTEGER NOT NULL DEFAULT 0")
            review_cols = {r[1] for r in db.execute("PRAGMA table_info(reviews)").fetchall()}
            if "auth_mode" not in review_cols:
                db.execute("ALTER TABLE reviews ADD COLUMN auth_mode TEXT NOT NULL DEFAULT 'legacy'")
            if "credential_generation" not in review_cols:
                db.execute("ALTER TABLE reviews ADD COLUMN credential_generation INTEGER NOT NULL DEFAULT 0")
            db.execute(
                "INSERT INTO board_meta(key, value) VALUES('schema_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(BOARD_SCHEMA_VERSION),),
            )
            db.execute(
                "INSERT INTO board_meta(key, value) VALUES('min_writer_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(BOARD_SCHEMA_VERSION),),
            )
            cred_cols = {r[1] for r in db.execute("PRAGMA table_info(agent_credentials)").fetchall()}
            if "generation" not in cred_cols:
                db.execute("ALTER TABLE agent_credentials ADD COLUMN generation INTEGER NOT NULL DEFAULT 1")
            if "revoked_at" not in cred_cols:
                db.execute("ALTER TABLE agent_credentials ADD COLUMN revoked_at TEXT")
            if "expires_at" not in cred_cols:
                db.execute("ALTER TABLE agent_credentials ADD COLUMN expires_at TEXT")
            unaudited = db.execute(
                """
                SELECT agent_id, COALESCE(generation, 1) AS gen
                FROM agent_credentials
                WHERE revoked_at IS NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM credential_audit ca
                      WHERE ca.agent_id = agent_credentials.agent_id
                        AND ca.action IN ('issue', 'rotate')
                        AND ca.auth_mode IN ('operator_override', 'self_token')
                  )
                """
            ).fetchall()
            if unaudited:
                mig_stamp = now()
                for aid_u, raw_gen in unaudited:
                    next_gen = int(raw_gen or 1) + 1
                    db.execute(
                        "UPDATE agent_credentials SET token_hash='', revoked_at=?, generation=? WHERE agent_id=?",
                        (mig_stamp, next_gen, aid_u),
                    )
                    db.execute(
                        """
                        INSERT INTO credential_audit(agent_id, action, actor, auth_mode, generation, created_at)
                        VALUES(?,?,?,?,?,?)
                        """,
                        (aid_u, "migration_revoke_unaudited", "system-migration", "migration", next_gen, mig_stamp),
                    )

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _verify_lease(row: sqlite3.Row, agent_id: str, token: str | None, fencing_token: int | None) -> int:
        if not row["claimed_by"] or row["claimed_by"] != agent_id:
            raise ValueError("鎖世代（fencing token）或認領憑證已失效，拒絕過期代理操作")
        if not isinstance(token, str) or not token or not row["claim_token_hash"]:
            raise ValueError("缺少有效認領憑證（token），拒絕過期或未授權操作")
        digest = hashlib.sha256(token.encode()).hexdigest()
        if not hmac.compare_digest(digest, row["claim_token_hash"]):
            raise ValueError("鎖世代（fencing token）或認領憑證已失效，拒絕過期代理操作")
        current_gen = int(row["fencing_token"] or 0)
        if fencing_token is None or int(fencing_token) != current_gen:
            raise ValueError("鎖世代（fencing token）或認領憑證已失效，拒絕過期代理操作")
        return current_gen

    def _verify_operator_override(self, user_auth: str | None) -> None:
        if not isinstance(user_auth, str) or not user_auth.strip():
            raise ValueError("強制接管需具備外部使用者授權憑證（EGG_OPERATOR_OVERRIDE_KEY / EGG_OPERATOR_OVERRIDE_FILE），代理禁止自行強制覆蓋")
        expected = os.environ.get("EGG_OPERATOR_OVERRIDE_KEY", "").strip()
        if not expected:
            key_path_raw = os.environ.get("EGG_OPERATOR_OVERRIDE_FILE", "").strip()
            if key_path_raw:
                key_path = Path(key_path_raw).resolve()
                board_dir = self.directory.resolve()
                if key_path == board_dir or board_dir in key_path.parents:
                    raise ValueError("使用者授權憑證檔不得置於共用看板目錄內")
                if key_path.is_file():
                    expected = key_path.read_text(encoding="utf8").strip()
        if not expected:
            raise ValueError("強制接管需具備外部使用者授權憑證（EGG_OPERATOR_OVERRIDE_KEY / EGG_OPERATOR_OVERRIDE_FILE），代理禁止自行強制覆蓋")
        if not hmac.compare_digest(user_auth.strip(), expected):
            raise ValueError("使用者授權憑證驗證失敗，拒絕強制接管")

    def issue_agent_credential(
        self,
        agent_id: str,
        *,
        rotate: bool = False,
        current_token: str | None = None,
        user_auth: str | None = None,
        actor: str = "operator",
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Issue or rotate a bound identity token; requires operator authorization or valid current token on rotation."""
        aid = _validate_agent_id(agent_id)
        actor_name = (actor or "").strip()[:60] or "operator"
        if ttl_seconds is not None and (type(ttl_seconds) is not int or ttl_seconds < 1):
            raise ValueError("ttl_seconds 必須為大於等於 1 的整數秒數")
        stamp = now()
        now_utc = datetime.now(timezone.utc)
        expires_at = (now_utc + timedelta(seconds=ttl_seconds)).isoformat() if ttl_seconds is not None else None
        token = secrets.token_hex(24)
        token_hash = hashlib.sha256(token.encode()).hexdigest()

        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM agents WHERE agent_id=?", (aid,)).fetchone():
                raise ValueError(f"找不到已登錄代理：{aid}")
            row = db.execute("SELECT * FROM agent_credentials WHERE agent_id=?", (aid,)).fetchone()
            existing_exp = _parse_iso(row["expires_at"]) if row else None
            is_expired = bool(existing_exp and now_utc >= existing_exp.astimezone(timezone.utc))
            is_active = bool(row and not row["revoked_at"] and not is_expired)

            if is_active and not rotate:
                raise ValueError(
                    f"代理 {aid} 已綁定有效身分憑證，預設禁止覆蓋；如需輪替須指定 rotate=True 並提供現有憑證或使用者授權"
                )

            auth_mode = ""
            if isinstance(user_auth, str) and user_auth.strip():
                self._verify_operator_override(user_auth)
                auth_mode = "operator_override"
            elif row and rotate and not row["revoked_at"]:
                if is_expired:
                    raise ValueError("審查代理身分憑證已逾期失效，不可自我輪替，須具外部使用者授權重新簽發")
                cur_tok = (current_token or "").strip() if isinstance(current_token, str) else ""
                if not cur_tok or not row["token_hash"] or not hmac.compare_digest(
                    hashlib.sha256(cur_tok.encode()).hexdigest(), row["token_hash"]
                ):
                    raise ValueError(
                        "簽發或輪替代理審查憑證須具外部使用者授權（EGG_OPERATOR_OVERRIDE_KEY / EGG_OPERATOR_OVERRIDE_FILE）或該代理現有有效憑證，禁止一般代理替其他代理發證"
                    )
                auth_mode = "self_token"
            else:
                raise ValueError(
                    "簽發或輪替代理審查憑證須具外部使用者授權（EGG_OPERATOR_OVERRIDE_KEY / EGG_OPERATOR_OVERRIDE_FILE）或該代理現有有效憑證，禁止一般代理替其他代理發證"
                )

            next_gen = (int(row["generation"] or 0) + 1) if row else 1
            action = "rotate" if row else "issue"
            db.execute(
                """
                INSERT INTO agent_credentials(agent_id, token_hash, issued_at, generation, revoked_at, expires_at)
                VALUES(?,?,?,?,NULL,?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    token_hash=excluded.token_hash,
                    issued_at=excluded.issued_at,
                    generation=excluded.generation,
                    revoked_at=NULL,
                    expires_at=excluded.expires_at
                """,
                (aid, token_hash, stamp, next_gen, expires_at),
            )
            db.execute(
                """
                INSERT INTO credential_audit(agent_id, action, actor, auth_mode, generation, created_at)
                VALUES(?,?,?,?,?,?)
                """,
                (aid, action, actor_name, auth_mode, next_gen, stamp),
            )
        return {
            "agent": aid,
            "agentToken": token,
            "issuedAt": stamp,
            "expiresAt": expires_at,
            "generation": next_gen,
            "rotated": bool(row),
            "authMode": auth_mode,
        }

    def revoke_agent_credential(
        self,
        agent_id: str,
        *,
        current_token: str | None = None,
        user_auth: str | None = None,
        actor: str = "operator",
    ) -> dict[str, Any]:
        """Revoke an active agent credential immediately; blocks replay of previously issued tokens."""
        aid = _validate_agent_id(agent_id)
        actor_name = (actor or "").strip()[:60] or "operator"
        stamp = now()
        now_utc = datetime.now(timezone.utc)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM agents WHERE agent_id=?", (aid,)).fetchone():
                raise ValueError(f"找不到已登錄代理：{aid}")
            row = db.execute("SELECT * FROM agent_credentials WHERE agent_id=?", (aid,)).fetchone()
            if not row or row["revoked_at"]:
                raise ValueError(f"代理 {aid} 目前無可撤銷的有效憑證")
            existing_exp = _parse_iso(row["expires_at"])
            is_expired = bool(existing_exp and now_utc >= existing_exp.astimezone(timezone.utc))

            if isinstance(user_auth, str) and user_auth.strip():
                self._verify_operator_override(user_auth)
                auth_mode = "operator_override"
            else:
                if is_expired:
                    raise ValueError("審查代理身分憑證已逾期，請以使用者授權執行撤銷")
                cur_tok = (current_token or "").strip() if isinstance(current_token, str) else ""
                if not cur_tok or not row["token_hash"] or not hmac.compare_digest(
                    hashlib.sha256(cur_tok.encode()).hexdigest(), row["token_hash"]
                ):
                    raise ValueError("撤銷代理審查憑證須具外部使用者授權或該代理現有有效憑證")
                auth_mode = "self_token"

            next_gen = int(row["generation"] or 0) + 1
            db.execute(
                "UPDATE agent_credentials SET token_hash='', revoked_at=?, generation=? WHERE agent_id=?",
                (stamp, next_gen, aid),
            )
            db.execute(
                """
                INSERT INTO credential_audit(agent_id, action, actor, auth_mode, generation, created_at)
                VALUES(?,?,?,?,?,?)
                """,
                (aid, "revoke", actor_name, auth_mode, next_gen, stamp),
            )
        return {"agent": aid, "revokedAt": stamp, "generation": next_gen, "authMode": auth_mode}

    @staticmethod
    def _verify_agent_identity(db: sqlite3.Connection, agent_id: str, agent_token: str | None) -> str:
        provided = (agent_token or "").strip() if isinstance(agent_token, str) else ""
        if not provided:
            raise ValueError("缺少審查代理身分憑證（reviewerToken），禁止僅以自報名稱執行交叉審查")
        row = db.execute(
            "SELECT token_hash, generation, revoked_at, expires_at FROM agent_credentials WHERE agent_id=?",
            (agent_id,),
        ).fetchone()
        # E-env: explicit credential revocation blocks ALL auth channels (including env token fallback)
        if row and row["revoked_at"]:
            raise ValueError("審查代理身分憑證已撤銷，禁止重放使用（含環境變數憑證）")
        env_token = _agent_env_token(agent_id)
        if env_token and hmac.compare_digest(provided, env_token):
            return "env"
        if not row:
            raise ValueError("審查代理身分憑證無效或未綁定，禁止冒用其他代理執行審查")
        exp = _parse_iso(row["expires_at"])
        if exp and datetime.now(timezone.utc) >= exp.astimezone(timezone.utc):
            raise ValueError("審查代理身分憑證已逾期失效，請重新授權簽發")
        # E-legacy: reject credentials lacking an authorized audit trail
        audited = db.execute(
            """
            SELECT 1 FROM credential_audit
            WHERE agent_id=? AND generation=? AND action IN ('issue', 'rotate') AND auth_mode IN ('operator_override', 'self_token')
            LIMIT 1
            """,
            (agent_id, int(row["generation"] or 1)),
        ).fetchone()
        if not audited:
            raise ValueError("偵測到未經授權稽核之舊版憑證，禁止使用；請由使用者授權重新簽發")
        if row["token_hash"] and hmac.compare_digest(hashlib.sha256(provided.encode()).hexdigest(), row["token_hash"]):
            return "credential"
        raise ValueError("審查代理身分憑證無效、已輪替失效或未綁定，禁止冒用其他代理執行審查")

    def register_agent(
        self,
        agent_id: str,
        display_name: str,
        role: str,
        worktree: str = "",
        branch: str = "",
        port_range: str = "",
        test_db: str = "",
        status: str = "active",
        current_task: str | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        aid = _validate_agent_id(agent_id)
        if status not in VALID_AGENT_STATUSES:
            raise ValueError("無效的代理狀態")
        if not (display_name or "").strip() or not (role or "").strip():
            raise ValueError("代理名稱與角色不可空白")
        stamp = now()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """
                INSERT INTO agents(
                    agent_id, display_name, role, worktree, branch, port_range,
                    test_db, status, current_task, note, heartbeat_at, updated_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    display_name=excluded.display_name,
                    role=excluded.role,
                    worktree=CASE WHEN excluded.worktree='' THEN agents.worktree ELSE excluded.worktree END,
                    branch=CASE WHEN excluded.branch='' THEN agents.branch ELSE excluded.branch END,
                    port_range=CASE WHEN excluded.port_range='' THEN agents.port_range ELSE excluded.port_range END,
                    test_db=CASE WHEN excluded.test_db='' THEN agents.test_db ELSE excluded.test_db END,
                    status=excluded.status,
                    current_task=COALESCE(excluded.current_task, agents.current_task),
                    note=CASE WHEN excluded.note='' THEN agents.note ELSE excluded.note END,
                    heartbeat_at=excluded.heartbeat_at,
                    updated_at=excluded.updated_at
                """,
                (
                    aid,
                    display_name.strip(),
                    role.strip(),
                    worktree.strip(),
                    branch.strip(),
                    port_range.strip(),
                    test_db.strip(),
                    status,
                    current_task,
                    note.strip(),
                    stamp,
                    stamp,
                ),
            )
            row = dict(db.execute("SELECT * FROM agents WHERE agent_id=?", (aid,)).fetchone())
        return row

    def heartbeat(
        self,
        agent_id: str,
        status: str = "active",
        current_task: str | None = None,
        note: str | None = None,
        task_id: str | None = None,
        progress_note: str | None = None,
        checkpoint: str | None = None,
        worktree: str | None = None,
        branch: str | None = None,
        token: str | None = None,
        fencing_token: int | None = None,
    ) -> dict[str, Any]:
        aid = _validate_agent_id(agent_id)
        if status not in VALID_AGENT_STATUSES:
            raise ValueError("無效的代理狀態")
        stamp = now()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT * FROM agents WHERE agent_id=?", (aid,)).fetchone()
            if not existing:
                zone = RESERVED_ZONES.get(aid, {})
                db.execute(
                    """
                    INSERT INTO agents(
                        agent_id, display_name, role, worktree, branch, port_range,
                        test_db, status, current_task, note, heartbeat_at, updated_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        aid,
                        zone.get("displayName", aid),
                        "，".join(zone.get("domains", ["協同代理"]))[:120],
                        (worktree or zone.get("worktreeHint", "")).strip(),
                        (branch or "").strip(),
                        zone.get("portRange", ""),
                        "",
                        status,
                        current_task or task_id,
                        (note or "").strip(),
                        stamp,
                        stamp,
                    ),
                )
            else:
                db.execute(
                    """
                    UPDATE agents SET
                        status=?,
                        current_task=COALESCE(?, current_task),
                        note=COALESCE(?, note),
                        worktree=COALESCE(NULLIF(?, ''), worktree),
                        branch=COALESCE(NULLIF(?, ''), branch),
                        heartbeat_at=?,
                        updated_at=?
                    WHERE agent_id=?
                    """,
                    (
                        status,
                        current_task or task_id,
                        note.strip() if note is not None else None,
                        (worktree or "").strip(),
                        (branch or "").strip(),
                        stamp,
                        stamp,
                        aid,
                    ),
                )
            if task_id:
                tid = _validate_task_id(task_id)
                task = db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
                if not task:
                    raise ValueError(f"找不到任務：{tid}")
                self._verify_lease(task, aid, token, fencing_token)
                db.execute(
                    """
                    UPDATE tasks SET
                        heartbeat_at=?,
                        progress_note=COALESCE(?, progress_note),
                        checkpoint=COALESCE(?, checkpoint),
                        updated_at=?
                    WHERE id=?
                    """,
                    (
                        stamp,
                        progress_note.strip() if progress_note is not None else None,
                        checkpoint.strip() if checkpoint is not None else None,
                        stamp,
                        tid,
                    ),
                )
            agent_row = dict(db.execute("SELECT * FROM agents WHERE agent_id=?", (aid,)).fetchone())
        return agent_row

    def create_task(
        self,
        task_id: str,
        title: str,
        module: str,
        owner: str | None = None,
        priority: str = "P1",
        scope: Any = (),
        depends: Any = (),
        progress_note: str = "",
        exist_ok: bool = False,
    ) -> dict[str, Any]:
        tid = _validate_task_id(task_id)
        if not (title or "").strip() or not (module or "").strip():
            raise ValueError("任務標題與所屬模組不可空白")
        clean_owner = _validate_agent_id(owner) if owner else None
        clean_scope = _clean_list(scope)
        clean_deps = _clean_list(depends)
        conflicts = _check_reserved_conflicts(clean_owner, clean_scope)
        if conflicts:
            raise ValueError("；".join(conflicts))
        stamp = now()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
            if existing:
                if exist_ok:
                    return self._format_task(dict(existing))
                raise ValueError(f"任務已存在：{tid}")
            db.execute(
                """
                INSERT INTO tasks(
                    id, title, module, owner, status, priority, scope, depends,
                    progress_note, checkpoint, claimed_by, claim_token_hash,
                    heartbeat_at, created_at, updated_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    tid,
                    title.strip(),
                    module.strip(),
                    clean_owner,
                    "open",
                    (priority or "P1").strip().upper(),
                    encoded(clean_scope),
                    encoded(clean_deps),
                    (progress_note or "").strip(),
                    "",
                    None,
                    None,
                    None,
                    stamp,
                    stamp,
                ),
            )
            row = dict(db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone())
        return self._format_task(row)

    def claim_task(self, task_id: str, agent_id: str, scope: Any = None) -> dict[str, Any]:
        tid = _validate_task_id(task_id)
        aid = _validate_agent_id(agent_id)
        stamp = now()
        token = secrets.token_hex(24)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
            if not row:
                raise ValueError(f"找不到任務：{tid}")
            if row["claimed_by"] and row["claimed_by"] != aid and row["status"] in {"claimed", "in_progress", "review"}:
                raise ValueError("任務已由其他代理認領，禁止覆蓋")
            if row["status"] == "done":
                raise ValueError("已完成任務不可重新認領")
            new_scope = _clean_list(scope) if scope is not None else json.loads(row["scope"])
            conflicts = _check_reserved_conflicts(aid, new_scope)
            if conflicts:
                raise ValueError("；".join(conflicts))
            next_gen = int(row["fencing_token"] or 0) + 1
            db.execute(
                """
                UPDATE tasks SET
                    claimed_by=?,
                    claim_token_hash=?,
                    fencing_token=?,
                    status='claimed',
                    scope=?,
                    heartbeat_at=?,
                    updated_at=?
                WHERE id=?
                """,
                (aid, token_hash, next_gen, encoded(new_scope), stamp, stamp, tid),
            )
            db.execute(
                "UPDATE agents SET current_task=?, heartbeat_at=?, updated_at=? WHERE agent_id=?",
                (tid, stamp, stamp, aid),
            )
            # Every lease holder stays a participant after release, so it can never review its own work.
            db.execute(
                "INSERT OR IGNORE INTO task_contributors(task_id, agent_id, first_claimed_at) VALUES(?,?,?)",
                (tid, aid, stamp),
            )
        return {"task": tid, "agent": aid, "token": token, "fencingToken": next_gen, "claimedAt": stamp}

    def update_progress(
        self,
        task_id: str,
        agent_id: str,
        status: str | None = None,
        progress_note: str | None = None,
        checkpoint: str | None = None,
        token: str | None = None,
        fencing_token: int | None = None,
    ) -> dict[str, Any]:
        tid = _validate_task_id(task_id)
        aid = _validate_agent_id(agent_id)
        if status is not None and status not in VALID_STATUSES:
            raise ValueError("無效的任務狀態")
        stamp = now()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
            if not row:
                raise ValueError(f"找不到任務：{tid}")
            self._verify_lease(row, aid, token, fencing_token)
            next_status = status or (
                "in_progress" if row["status"] in {"open", "claimed"} else row["status"]
            )
            db.execute(
                """
                UPDATE tasks SET
                    status=?,
                    progress_note=COALESCE(?, progress_note),
                    checkpoint=COALESCE(?, checkpoint),
                    heartbeat_at=?,
                    updated_at=?
                WHERE id=?
                """,
                (
                    next_status,
                    progress_note.strip() if progress_note is not None else None,
                    checkpoint.strip() if checkpoint is not None else None,
                    stamp,
                    stamp,
                    tid,
                ),
            )
            db.execute(
                "UPDATE agents SET heartbeat_at=?, updated_at=? WHERE agent_id=?",
                (stamp, stamp, aid),
            )
            updated = dict(db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone())
        return self._format_task(updated)

    def release_task(
        self,
        task_id: str,
        agent_id: str,
        status: str = "open",
        note: str = "",
        token: str | None = None,
        fencing_token: int | None = None,
    ) -> dict[str, Any]:
        tid = _validate_task_id(task_id)
        aid = _validate_agent_id(agent_id)
        if status not in VALID_STATUSES:
            raise ValueError("無效的任務狀態")
        stamp = now()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
            if not row:
                raise ValueError(f"找不到任務：{tid}")
            self._verify_lease(row, aid, token, fencing_token)
            db.execute(
                """
                UPDATE tasks SET
                    status=?,
                    claimed_by=NULL,
                    claim_token_hash=NULL,
                    progress_note=CASE WHEN ?='' THEN progress_note ELSE ? END,
                    updated_at=?
                WHERE id=?
                """,
                (status, note.strip(), note.strip(), stamp, tid),
            )
            db.execute(
                """
                UPDATE agents SET
                    current_task=CASE WHEN current_task=? THEN NULL ELSE current_task END,
                    heartbeat_at=?,
                    updated_at=?
                WHERE agent_id=?
                """,
                (tid, stamp, stamp, aid),
            )
            updated = dict(db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone())
        return self._format_task(updated)

    def recover_task(
        self,
        task_id: str,
        operator: str,
        reason: str,
        stale_seconds: int = 1800,
        force: bool = False,
        user_auth: str | None = None,
    ) -> dict[str, Any]:
        tid = _validate_task_id(task_id)
        op = _validate_agent_id(operator)
        if not (reason or "").strip():
            raise ValueError("異常復原必須提供原因與檢查點說明")
        if type(stale_seconds) is not int or stale_seconds < MIN_STALE_SECONDS:
            raise ValueError(f"staleSeconds 下限為 {MIN_STALE_SECONDS} 秒，禁止以極小逾時搶佔鎖")
        stamp = now()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
            if not row:
                raise ValueError(f"找不到任務：{tid}")
            if row["status"] == "done":
                raise ValueError("已完成任務無需復原")
            holder = row["claimed_by"]
            if holder and holder != op and row["status"] in {"claimed", "in_progress", "review"}:
                if force:
                    self._verify_operator_override(user_auth)
                else:
                    hb = _parse_iso(row["heartbeat_at"]) or _parse_iso(row["updated_at"])
                    age = (datetime.now(timezone.utc) - hb.astimezone(timezone.utc)).total_seconds() if hb else 999999
                    if age < stale_seconds:
                        raise ValueError(
                            f"持有代理 {holder} 仍有近期心跳（{int(age)} 秒前），禁止覆蓋；須達逾時門檻（>= {stale_seconds}s）或具使用者授權憑證"
                        )
            elif force:
                self._verify_operator_override(user_auth)
            next_gen = int(row["fencing_token"] or 0) + 1
            db.execute(
                """
                UPDATE tasks SET
                    status='open',
                    claimed_by=NULL,
                    claim_token_hash=NULL,
                    fencing_token=?,
                    progress_note=?,
                    updated_at=?
                WHERE id=?
                """,
                (next_gen, f"[復原 {stamp}] {reason.strip()}", stamp, tid),
            )
            if holder:
                db.execute(
                    "UPDATE agents SET current_task=CASE WHEN current_task=? THEN NULL ELSE current_task END WHERE agent_id=?",
                    (tid, holder),
                )
            db.execute(
                """
                INSERT INTO handoffs(from_agent, to_agent, task_id, summary, next_steps, blockers, verification, created_at)
                VALUES(?,?,?,?,?,?,?,?)
                """,
                (
                    holder or op,
                    op,
                    tid,
                    f"任務鎖異常復原：{reason.strip()}",
                    "核對原工作樹、checkpoint 與最新 HEAD 後重新認領",
                    reason.strip(),
                    "{}",
                    stamp,
                ),
            )
            updated = dict(db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone())
        return self._format_task(updated)

    def submit_review(
        self,
        task_id: str,
        reviewer: str,
        verdict: str,
        summary: str,
        commit_sha: str = "",
        checks: Any = None,
        *,
        reviewer_token: str | None = None,
    ) -> dict[str, Any]:
        tid = _validate_task_id(task_id)
        rev = _validate_agent_id(reviewer)
        if verdict not in VALID_VERDICTS:
            raise ValueError("無效的審查結論（僅限 approved / changes_requested / comment）")
        if not (summary or "").strip():
            raise ValueError("審查摘要不可空白")
        clean_checks = _clean_list(checks)
        stamp = now()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
            if not row:
                raise ValueError(f"找不到任務：{tid}")
            author = row["claimed_by"] or row["owner"] or ""
            # Owner (creator), current holder, and any past lease holder or protected writer are all authors.
            participants = {row["owner"], row["claimed_by"]}
            participants.update(
                r[0] for r in db.execute("SELECT agent_id FROM task_contributors WHERE task_id=?", (tid,))
            )
            participants.update(
                r[0] for r in db.execute("SELECT DISTINCT agent_id FROM protected_writes WHERE task_id=?", (tid,))
            )
            if rev in participants:
                raise ValueError("禁止自我審查，須由另一位代理執行交叉審查")
            if not db.execute("SELECT 1 FROM agents WHERE agent_id=?", (rev,)).fetchone():
                raise ValueError(f"找不到審查代理：{rev}")
            auth_mode = self._verify_agent_identity(db, rev, reviewer_token)
            cred_gen = 0
            if auth_mode == "credential":
                gen_row = db.execute(
                    "SELECT COALESCE(generation, 1) AS gen FROM agent_credentials WHERE agent_id=?",
                    (rev,),
                ).fetchone()
                cred_gen = int(gen_row["gen"] or 1) if gen_row else 1
            cur = db.execute(
                """
                INSERT INTO reviews(
                    task_id, reviewer, author, commit_sha, verdict, summary, checks,
                    auth_mode, credential_generation, created_at
                )
                VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    tid,
                    rev,
                    author or "unassigned",
                    (commit_sha or "").strip(),
                    verdict,
                    summary.strip(),
                    encoded(clean_checks),
                    auth_mode,
                    cred_gen,
                    stamp,
                ),
            )
            if verdict == "approved" and row["status"] == "review":
                db.execute(
                    "UPDATE tasks SET status='done', claimed_by=NULL, claim_token_hash=NULL, updated_at=? WHERE id=?",
                    (stamp, tid),
                )
            elif verdict == "changes_requested" and row["status"] in {"review", "done"}:
                db.execute(
                    "UPDATE tasks SET status='in_progress', updated_at=? WHERE id=?",
                    (stamp, tid),
                )
            review_row = dict(db.execute("SELECT * FROM reviews WHERE id=?", (cur.lastrowid,)).fetchone())
        review_row["checks"] = json.loads(review_row["checks"])
        return review_row

    def record_handoff(
        self,
        from_agent: str,
        to_agent: str,
        summary: str,
        next_steps: str = "",
        blockers: str = "",
        task_id: str | None = None,
        worktree: str = "",
        branch: str = "",
        head: str = "",
        verification: Any = None,
    ) -> dict[str, Any]:
        src = _validate_agent_id(from_agent)
        dst = _validate_agent_id(to_agent)
        if not (summary or "").strip():
            raise ValueError("交接摘要不可空白")
        tid = _validate_task_id(task_id) if task_id else None
        stamp = now()
        ver_json = encoded(verification if verification is not None else {})
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute(
                """
                INSERT INTO handoffs(
                    from_agent, to_agent, task_id, worktree, branch, head,
                    summary, next_steps, blockers, verification, created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    src,
                    dst,
                    tid,
                    (worktree or "").strip(),
                    (branch or "").strip(),
                    (head or "").strip(),
                    summary.strip(),
                    (next_steps or "").strip(),
                    (blockers or "").strip(),
                    ver_json,
                    stamp,
                ),
            )
            row = dict(db.execute("SELECT * FROM handoffs WHERE id=?", (cur.lastrowid,)).fetchone())
        row["verification"] = json.loads(row["verification"])
        return row

    def lease_port(self, port: int, agent_id: str, purpose: str) -> dict[str, Any]:
        if type(port) is not int or not (DEDICATED_PORT_MIN <= port <= DEDICATED_PORT_MAX):
            raise ValueError(f"測試 Port 須介於 {DEDICATED_PORT_MIN}–{DEDICATED_PORT_MAX}")
        aid = _validate_agent_id(agent_id)
        if not (purpose or "").strip():
            raise ValueError("Port 用途不可空白")
        stamp = now()
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT * FROM port_leases WHERE port=?", (port,)).fetchone()
            if existing and existing["agent_id"] != aid:
                raise ValueError(f"Port {port} 已由 {existing['agent_id']} 鎖定，不可覆蓋")
            db.execute(
                """
                INSERT INTO port_leases(port, agent_id, purpose, leased_at) VALUES(?,?,?,?)
                ON CONFLICT(port) DO UPDATE SET purpose=excluded.purpose, leased_at=excluded.leased_at
                """,
                (port, aid, purpose.strip(), stamp),
            )
            row = dict(db.execute("SELECT * FROM port_leases WHERE port=?", (port,)).fetchone())
        return row

    def release_port(self, port: int, agent_id: str) -> dict[str, Any]:
        aid = _validate_agent_id(agent_id)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT * FROM port_leases WHERE port=?", (port,)).fetchone()
            if not existing:
                raise ValueError(f"找不到 Port {port} 租約")
            if existing["agent_id"] != aid:
                raise ValueError(f"Port {port} 由 {existing['agent_id']} 持有，不可釋放")
            db.execute("DELETE FROM port_leases WHERE port=?", (port,))
        return {"released": port, "agent": aid}

    def quota_handoff(
        self,
        task_id: str,
        agent_id: str,
        reason: str,
        checkpoint: str = "",
        next_steps: str = "",
        to_agent: str = "claude-code",
        token: str | None = None,
        fencing_token: int | None = None,
    ) -> dict[str, Any]:
        tid = _validate_task_id(task_id)
        aid = _validate_agent_id(agent_id)
        dst = _validate_agent_id(to_agent)
        if not (reason or "").strip():
            raise ValueError("額度耗盡交接必須說明原因")
        stamp = now()
        resume_cmd = f"python -m tools.coord claim --id {tid} --agent {dst}"
        final_next = (next_steps or "").strip() or f"由 {dst} 核對 checkpoint 後執行：{resume_cmd}"
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
            if not row:
                raise ValueError(f"找不到任務：{tid}")
            if row["status"] == "done":
                raise ValueError("已完成任務無需額度交接")
            self._verify_lease(row, aid, token, fencing_token)
            saved_cp = (checkpoint or "").strip() or (row["checkpoint"] or "")
            db.execute(
                """
                UPDATE tasks SET
                    status='open',
                    claimed_by=NULL,
                    claim_token_hash=NULL,
                    checkpoint=?,
                    progress_note=?,
                    updated_at=?
                WHERE id=?
                """,
                (saved_cp, f"[額度耗盡交接 {stamp}] {reason.strip()}", stamp, tid),
            )
            db.execute(
                """
                UPDATE agents SET
                    status='paused',
                    current_task=NULL,
                    note=?,
                    heartbeat_at=?,
                    updated_at=?
                WHERE agent_id=?
                """,
                (f"額度耗盡已保存交接：{reason.strip()}", stamp, stamp, aid),
            )
            wt_row = db.execute("SELECT worktree, branch FROM agents WHERE agent_id=?", (aid,)).fetchone()
            wt = wt_row["worktree"] if wt_row else ""
            br = wt_row["branch"] if wt_row else ""
            cur = db.execute(
                """
                INSERT INTO handoffs(
                    from_agent, to_agent, task_id, worktree, branch, head,
                    summary, next_steps, blockers, verification, created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    aid,
                    dst,
                    tid,
                    wt,
                    br,
                    "",
                    f"額度耗盡交接（已保存進度與鎖釋放）：{reason.strip()}",
                    final_next,
                    reason.strip(),
                    encoded({"quotaExhausted": True, "checkpoint": saved_cp, "resumeCommand": resume_cmd}),
                    stamp,
                ),
            )
            task_out = self._format_task(dict(db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()))
            handoff_out = dict(db.execute("SELECT * FROM handoffs WHERE id=?", (cur.lastrowid,)).fetchone())
            handoff_out["verification"] = json.loads(handoff_out["verification"])
        return {"task": task_out, "handoff": handoff_out, "resumeCommand": resume_cmd}

    def write_protected(
        self,
        task_id: str,
        agent_id: str,
        resource: str,
        payload: Any,
        *,
        token: str,
        fencing_token: int,
    ) -> dict[str, Any]:
        """Controlled write gate: rejects stale/zombie holders whose fencing_token or token is superseded."""
        tid = _validate_task_id(task_id)
        aid = _validate_agent_id(agent_id)
        res_name = (resource or "").strip()
        if not res_name:
            raise ValueError("受控資源名稱不可空白")
        stamp = now()
        encoded_payload = encoded(payload)
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
            if not row:
                raise ValueError(f"找不到任務：{tid}")
            gen = self._verify_lease(row, aid, token, fencing_token)
            raw_scope = json.loads(row["scope"] or "[]")
            allowed_scope = _normalize_scope_entries(raw_scope)
            res_norm = _normalize_scope_entries([res_name])[0]
            if allowed_scope and not any(paths_overlap(allowed, res_norm) for allowed in allowed_scope):
                raise ValueError(f"資源 {res_name} 超出任務核准範圍")
            cur = db.execute(
                """
                INSERT INTO protected_writes(task_id, fencing_token, agent_id, resource, payload, created_at)
                VALUES(?,?,?,?,?,?)
                """,
                (tid, gen, aid, res_name, encoded_payload, stamp),
            )
            out = dict(db.execute("SELECT * FROM protected_writes WHERE id=?", (cur.lastrowid,)).fetchone())
        out["payload"] = json.loads(out["payload"])
        return out

    @staticmethod
    def _format_task(row: dict[str, Any]) -> dict[str, Any]:
        row = dict(row)
        row.pop("claim_token_hash", None)
        row["scope"] = json.loads(row.get("scope") or "[]")
        row["depends"] = json.loads(row.get("depends") or "[]")
        return row

    def snapshot(
        self,
        claims_dir: Path | None = None,
        provider_status: dict[str, Any] | None = None,
        stale_seconds: int = 1800,
    ) -> dict[str, Any]:
        with closing(self._connect()) as db:
            agents = [dict(r) for r in db.execute("SELECT * FROM agents ORDER BY agent_id")]
            tasks = [
                self._format_task(r)
                for r in db.execute("SELECT * FROM tasks ORDER BY priority ASC, created_at ASC")
            ]
            raw_reviews = []
            for r in db.execute("SELECT * FROM reviews ORDER BY id DESC LIMIT 40"):
                d = dict(r)
                d["checks"] = json.loads(d.get("checks") or "[]")
                raw_reviews.append(d)
            board_meta = {r["key"]: r["value"] for r in db.execute("SELECT key, value FROM board_meta")}
            all_audit_rows = db.execute(
                """
                SELECT agent_id, action, auth_mode, generation, created_at
                FROM credential_audit
                ORDER BY id ASC
                """
            ).fetchall()
            cred_revoked_rows = db.execute(
                "SELECT agent_id, revoked_at FROM agent_credentials WHERE revoked_at IS NOT NULL"
            ).fetchall()
            handoffs = []
            for r in db.execute("SELECT * FROM handoffs ORDER BY id DESC LIMIT 40"):
                d = dict(r)
                try:
                    d["verification"] = json.loads(d.get("verification") or "{}")
                except ValueError:
                    d["verification"] = {}
                handoffs.append(d)
            leases = [dict(r) for r in db.execute("SELECT * FROM port_leases ORDER BY port ASC")]
            cred_rows = db.execute(
                """
                SELECT ac.agent_id, ac.expires_at
                FROM agent_credentials ac
                WHERE ac.revoked_at IS NULL
                  AND EXISTS (
                      SELECT 1 FROM credential_audit ca
                      WHERE ca.agent_id = ac.agent_id
                        AND ca.generation = COALESCE(ac.generation, 1)
                        AND ca.action IN ('issue', 'rotate')
                        AND ca.auth_mode IN ('operator_override', 'self_token')
                  )
                """
            ).fetchall()
            revoked_agents = {r[0] for r in db.execute("SELECT agent_id FROM agent_credentials WHERE revoked_at IS NOT NULL").fetchall()}
            cred_audit = [dict(r) for r in db.execute("SELECT * FROM credential_audit ORDER BY id DESC LIMIT 20")]

        done_ids = {t["id"] for t in tasks if t["status"] == "done"}
        now_utc = datetime.now(timezone.utc)
        authorized_gens: set[tuple[str, int]] = set()
        agent_audit_events: dict[str, list[tuple[datetime | None, str, str]]] = {}
        earliest_revoke_utc: dict[str, datetime] = {}
        for r in all_audit_rows:
            aid_a = r["agent_id"]
            act_a = r["action"]
            mode_a = r["auth_mode"]
            ts = _parse_iso(r["created_at"])
            ts_utc = ts.astimezone(timezone.utc) if ts else None
            agent_audit_events.setdefault(aid_a, []).append((ts_utc, act_a, mode_a))
            if act_a in {"issue", "rotate"} and mode_a in {"operator_override", "self_token"}:
                authorized_gens.add((aid_a, int(r["generation"] or 0)))
            elif act_a in {"revoke", "migration_revoke_unaudited"} and ts_utc is not None:
                prev = earliest_revoke_utc.get(aid_a)
                if prev is None or ts_utc < prev:
                    earliest_revoke_utc[aid_a] = ts_utc

        for rr in cred_revoked_rows:
            ts = _parse_iso(rr["revoked_at"])
            if ts:
                ts_utc = ts.astimezone(timezone.utc)
                prev = earliest_revoke_utc.get(rr["agent_id"])
                if prev is None or ts_utc < prev:
                    earliest_revoke_utc[rr["agent_id"]] = ts_utc

        reviews: list[dict[str, Any]] = []
        quarantined_reviews: list[dict[str, Any]] = []
        for d in raw_reviews:
            mode = d.get("auth_mode") or "legacy"
            gen = int(d.get("credential_generation") or 0)
            rev_agent = d.get("reviewer") or ""
            row_ts = _parse_iso(d.get("created_at"))
            row_utc = row_ts.astimezone(timezone.utc) if row_ts else None
            revoke_cutoff = earliest_revoke_utc.get(rev_agent)
            if mode == "env":
                d["auditVerified"] = True
                d["trustStatus"] = "verified_env"
                reviews.append(d)
            elif mode == "credential":
                if gen > 0 and (rev_agent, gen) in authorized_gens:
                    d["auditVerified"] = True
                    d["trustStatus"] = "verified_credential"
                    reviews.append(d)
                else:
                    latest_ev = None
                    for ev_ts, ev_act, ev_mode in agent_audit_events.get(rev_agent, ()):
                        if row_utc is None or ev_ts is None or ev_ts <= row_utc:
                            latest_ev = (ev_ts, ev_act, ev_mode)
                    if (
                        latest_ev is not None
                        and latest_ev[1] in {"issue", "rotate"}
                        and latest_ev[2] in {"operator_override", "self_token"}
                        and rev_agent not in revoked_agents
                    ):
                        d["auditVerified"] = False
                        d["trustStatus"] = "legacy_writer_post_reauth"
                        reviews.append(d)
                    elif (
                        latest_ev is not None and latest_ev[1] in {"revoke", "migration_revoke_unaudited"}
                    ) or (revoke_cutoff is not None and (row_utc is None or row_utc >= revoke_cutoff)):
                        d["auditVerified"] = False
                        d["trustStatus"] = "quarantined_legacy_post_revoke"
                        quarantined_reviews.append(d)
                    else:
                        d["auditVerified"] = False
                        d["trustStatus"] = "legacy_pre_audit"
                        reviews.append(d)
            else:
                d["auditVerified"] = False
                d["trustStatus"] = "legacy_pre_audit"
                reviews.append(d)

        bound_agents: set[str] = set()
        for r in cred_rows:
            exp = _parse_iso(r["expires_at"])
            if not exp or now_utc < exp.astimezone(timezone.utc):
                bound_agents.add(r["agent_id"])
        blockers: list[dict[str, Any]] = []
        for t in tasks:
            if t["status"] in {"blocked", "failed"}:
                blockers.append({"taskId": t["id"], "type": t["status"], "holder": t["claimed_by"], "reason": t["progress_note"] or t["status"]})
            elif t["claimed_by"] and t["status"] in {"claimed", "in_progress", "review"}:
                hb = _parse_iso(t.get("heartbeat_at")) or _parse_iso(t.get("updated_at"))
                if hb and (now_utc - hb.astimezone(timezone.utc)).total_seconds() >= stale_seconds:
                    blockers.append({
                        "taskId": t["id"],
                        "type": "stale_lock",
                        "holder": t["claimed_by"],
                        "reason": f"鎖持有者 {t['claimed_by']} 心跳已逾時（最後心跳 {t.get('heartbeat_at')}）",
                    })

        for agent in agents:
            aid = agent["agent_id"]
            agent["git"] = _inspect_worktree(agent.get("worktree", ""))
            agent["identityBound"] = aid in bound_agents or (aid not in revoked_agents and bool(_agent_env_token(aid)))
            related = [t for t in tasks if t.get("owner") == aid or t.get("claimed_by") == aid]
            agent["counts"] = {
                "done": sum(1 for t in related if t["status"] == "done"),
                "active": sum(1 for t in related if t["status"] in {"claimed", "in_progress", "review"}),
                "open": sum(1 for t in related if t["status"] == "open"),
                "blocked": sum(1 for t in related if t["status"] in {"blocked", "failed"}),
            }
            executable = [
                t
                for t in tasks
                if t["status"] == "open"
                and t.get("owner") == aid
                and all(dep in done_ids for dep in t.get("depends", []))
            ]
            agent["nextExecutable"] = (
                {"id": executable[0]["id"], "title": executable[0]["title"], "priority": executable[0]["priority"]}
                if executable
                else None
            )

        claims_base = claims_dir or claims_location()
        writer_claims: list[dict[str, Any]] = []
        scope_waits: list[dict[str, Any]] = []
        legacy_claims: list[dict[str, Any]] = []
        try:
            claims = Claims(claims_base)
            writer_claims = claims.listing()
            scope_waits = claims.waiting()
            if claims_dir is None:
                legacy_claims = legacy_local_claims()
        except (OSError, sqlite3.Error, ValueError):
            pass

        legacy_holders = audit_holder_dir(claims_base / "holders") + audit_holder_dir(self.directory / "holders")
        security_alerts: list[dict[str, str]] = []
        for b in blockers:
            security_alerts.append(
                {
                    "type": b["type"],
                    "severity": "warn" if b["type"] == "stale_lock" else "error",
                    "title": str(b["taskId"]),
                    "detail": str(b["reason"]),
                }
            )
        for lh in legacy_holders:
            security_alerts.append(
                {
                    "type": "legacy_plaintext_holder",
                    "severity": "warn",
                    "title": str(lh["task"]),
                    "detail": f"偵測到舊版明文 holder 憑證（建議由原持有者釋放後重領以轉為 DPAPI）：{lh['file']}",
                }
            )
        for lc in legacy_claims:
            security_alerts.append(
                {
                    "type": "legacy_local_claim",
                    "severity": "warn",
                    "title": str(lc["task"]),
                    "detail": f"工作樹本地舊寫入鎖：{lc['legacyPath']}",
                }
            )
        for qr in quarantined_reviews:
            security_alerts.append(
                {
                    "type": "unverified_legacy_review",
                    "severity": "error",
                    "title": f"{qr['task_id']} · {qr['reviewer']}",
                    "detail": (
                        f"偵測到憑證撤銷後寫入之未稽核舊版審查（generation=#{qr.get('credential_generation', 0)}），"
                        "已自正式審查清單隔離；請停用舊版候選站（如 V5/8876）並以授權憑證重審"
                    ),
                }
            )

        status_summary = {
            "done": sum(1 for t in tasks if t["status"] == "done"),
            "review": sum(1 for t in tasks if t["status"] == "review"),
            "active": sum(1 for t in tasks if t["status"] in {"claimed", "in_progress"}),
            "open": sum(1 for t in tasks if t["status"] == "open"),
            "blocked": sum(1 for t in tasks if t["status"] in {"blocked", "failed"}),
            "manualAuthRequired": len(blockers) + len(legacy_holders) + len(legacy_claims) + len(quarantined_reviews),
        }

        return {
            "agents": agents,
            "tasks": tasks,
            "reviews": reviews,
            "quarantinedReviews": quarantined_reviews,
            "boardMeta": board_meta,
            "handoffs": handoffs,
            "portLeases": leases,
            "writerClaims": writer_claims,
            "legacyLocalClaims": legacy_claims,
            "scopeWaits": scope_waits,
            "blockers": blockers,
            "securityAlerts": security_alerts,
            "credentialAudit": cred_audit,
            "statusSummary": status_summary,
            "providerStatus": provider_status or {},
            "reservedZones": RESERVED_ZONES,
            "securityBoundary": SECURITY_BOUNDARY_NOTE,
            "minStaleSeconds": MIN_STALE_SECONDS,
            "observed": now(),
        }


def _provider_status_from_engine(engine) -> dict[str, Any]:
    mapping = {"antigravity": "antigravity", "claude-code": "claude", "codex": "codex"}
    try:
        quota_cfg = engine.store.setting("quota_settings", {}) or {}
    except (OSError, sqlite3.Error, ValueError):
        quota_cfg = {}
    with engine.lock:
        cache = dict(getattr(engine, "cache", {}) or {})
    out: dict[str, Any] = {}
    for collab_id, provider_id in mapping.items():
        info = dict(cache.get(provider_id) or {})
        cfg = dict(quota_cfg.get(provider_id) or {})
        out[collab_id] = {
            "provider": provider_id,
            "ready": bool(info.get("ready", False)),
            "auth": info.get("auth"),
            "plan": info.get("plan") or info.get("google_ai_plan") or info.get("plan_tier"),
            "quota": info.get("quota"),
            "quotaWindows": info.get("quota_windows"),
            "models": list(info.get("models") or []),
            "reserve": cfg.get("reserve"),
        }
    return out


def register(app, engine):
    board = CoordinationBoard()
    engine.coordination = board
    api = APIRouter(prefix="/api/collab")

    @api.get("/board")
    def get_board():
        return board.snapshot(provider_status=_provider_status_from_engine(engine))

    @api.post("/agents/heartbeat")
    def post_heartbeat(data: dict):
        return board.heartbeat(
            data.get("agent", ""),
            status=data.get("status", "active"),
            current_task=data.get("currentTask"),
            note=data.get("note"),
            task_id=data.get("taskId"),
            progress_note=data.get("progressNote"),
            checkpoint=data.get("checkpoint"),
            worktree=data.get("worktree"),
            branch=data.get("branch"),
            token=data.get("token"),
            fencing_token=data.get("fencingToken"),
        )

    @api.post("/tasks")
    def post_task(data: dict):
        return board.create_task(
            data.get("id", ""),
            data.get("title", ""),
            data.get("module", ""),
            owner=data.get("owner"),
            priority=data.get("priority", "P1"),
            scope=data.get("scope", ()),
            depends=data.get("depends", ()),
            progress_note=data.get("progressNote", ""),
        )

    @api.post("/tasks/{task_id}/claim")
    def post_claim(task_id: str, data: dict):
        return board.claim_task(task_id, data.get("agent", ""), scope=data.get("scope"))

    @api.post("/tasks/{task_id}/progress")
    def post_progress(task_id: str, data: dict):
        return board.update_progress(
            task_id,
            data.get("agent", ""),
            status=data.get("status"),
            progress_note=data.get("progressNote"),
            checkpoint=data.get("checkpoint"),
            token=data.get("token"),
            fencing_token=data.get("fencingToken"),
        )

    @api.post("/tasks/{task_id}/release")
    def post_release(task_id: str, data: dict):
        return board.release_task(
            task_id,
            data.get("agent", ""),
            status=data.get("status", "open"),
            note=data.get("note", ""),
            token=data.get("token"),
            fencing_token=data.get("fencingToken"),
        )

    @api.post("/tasks/{task_id}/recover")
    def post_recover(task_id: str, data: dict):
        return board.recover_task(
            task_id,
            data.get("operator", ""),
            data.get("reason", ""),
            stale_seconds=int(data.get("staleSeconds", 1800)),
            force=bool(data.get("force", False)),
            user_auth=data.get("userAuth"),
        )

    @api.post("/tasks/{task_id}/quota-handoff")
    def post_quota_handoff(task_id: str, data: dict):
        return board.quota_handoff(
            task_id,
            data.get("agent", ""),
            data.get("reason", ""),
            checkpoint=data.get("checkpoint", ""),
            next_steps=data.get("nextSteps", ""),
            to_agent=data.get("toAgent", "claude-code"),
            token=data.get("token"),
            fencing_token=data.get("fencingToken"),
        )

    @api.post("/tasks/{task_id}/protected-write")
    def post_protected_write(task_id: str, data: dict):
        return board.write_protected(
            task_id,
            data.get("agent", ""),
            data.get("resource", ""),
            data.get("payload"),
            token=data.get("token", ""),
            fencing_token=int(data.get("fencingToken") or 0),
        )

    @api.post("/agents/{agent_id}/credential")
    def post_issue_credential(agent_id: str, data: dict | None = None):
        body = data or {}
        return board.issue_agent_credential(
            agent_id,
            rotate=bool(body.get("rotate", False)),
            current_token=body.get("currentToken"),
            user_auth=body.get("userAuth"),
            actor=body.get("actor", "dashboard-operator"),
            ttl_seconds=body.get("ttlSeconds"),
        )

    @api.post("/agents/{agent_id}/credential/revoke")
    def post_revoke_credential(agent_id: str, data: dict | None = None):
        body = data or {}
        return board.revoke_agent_credential(
            agent_id,
            current_token=body.get("currentToken"),
            user_auth=body.get("userAuth"),
            actor=body.get("actor", "dashboard-operator"),
        )

    @api.post("/tasks/{task_id}/review")
    def post_review(task_id: str, data: dict):
        return board.submit_review(
            task_id,
            data.get("reviewer", ""),
            data.get("verdict", ""),
            data.get("summary", ""),
            commit_sha=data.get("commitSha", ""),
            checks=data.get("checks"),
            reviewer_token=data.get("reviewerToken"),
        )

    @api.post("/handoffs")
    def post_handoff(data: dict):
        return board.record_handoff(
            data.get("fromAgent", ""),
            data.get("toAgent", ""),
            data.get("summary", ""),
            next_steps=data.get("nextSteps", ""),
            blockers=data.get("blockers", ""),
            task_id=data.get("taskId"),
            worktree=data.get("worktree", ""),
            branch=data.get("branch", ""),
            head=data.get("head", ""),
            verification=data.get("verification"),
        )

    @api.post("/ports/lease")
    def post_lease_port(data: dict):
        return board.lease_port(int(data.get("port", 0)), data.get("agent", ""), data.get("purpose", ""))

    @api.post("/ports/release")
    def post_release_port(data: dict):
        return board.release_port(int(data.get("port", 0)), data.get("agent", ""))

    app.include_router(api)
    return board
