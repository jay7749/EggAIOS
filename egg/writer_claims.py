# SPDX-License-Identifier: Apache-2.0
"""Cross-chat advisory claims indexed by Git common directory and case-folded file scope."""
import hashlib
import json
import os
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path
from .portfolio import git
from .storage import now

def identity(root):
    path=Path(root).resolve()
    if Path(git(path,"rev-parse","--show-toplevel")).resolve()!=path:
        raise ValueError("請指定完整工作樹根目錄")
    common=Path(git(path,"rev-parse","--path-format=absolute","--git-common-dir")).resolve()
    return os.path.normcase(str(common)),os.path.normcase(str(path))

def paths_overlap(a: str, b: str) -> bool:
    """Return True when two normalized repo-relative paths overlap hierarchically."""
    if a == "*" or b == "*" or a == b:
        return True
    return a.startswith(b + "/") or b.startswith(a + "/")


def _canonical_symlink_targets(root: Path, rel: str) -> list[str]:
    """Validate symlinks/junctions stay inside repo root and return any canonical target path."""
    root_resolved = root.resolve()
    parts = rel.split("/")
    cur = root
    extras: list[str] = []
    for idx, part in enumerate(parts):
        cur = cur / part
        if cur.is_symlink() or (idx == len(parts) - 1 and cur.exists()):
            resolved_cur = cur.resolve()
            try:
                rel_prefix = resolved_cur.relative_to(root_resolved)
            except ValueError as exc:
                raise ValueError("符號連結超出專案工作樹範圍") from exc
            remaining = parts[idx + 1 :]
            full_target = rel_prefix.joinpath(*remaining) if remaining else rel_prefix
            canon = full_target.as_posix().casefold()
            if canon and canon != rel:
                if any(seg in {"", ".", ".."} or seg.casefold() == ".git" for seg in canon.split("/")):
                    raise ValueError("符號連結目標超出專案或觸及保留目錄")
                extras.append(canon)
    return extras


def normalize(files, root=None):
    if not files or len(files) > 400:
        raise ValueError("請提供相對檔名或單一 *")
    result = set()
    root_path = Path(root) if root is not None else None
    for f in files:
        if f == "*" and len(files) == 1:
            return ["*"]
        cleaned = f.replace("\\", "/")
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        if len(cleaned) > 1:
            cleaned = cleaned.rstrip("/")
        names = cleaned.split("/")
        if any(
            not n
            or n in {".", ".."}
            or n.casefold() == ".git"
            or any(c in n for c in ':*?<>|"')
            or n.endswith((" ", "."))
            for n in names
        ):
            raise ValueError("檔名超出專案或含有保留字元")
        rel_norm = "/".join(names)
        result.add(rel_norm.casefold())
        if root_path is not None:
            for extra in _canonical_symlink_targets(root_path, rel_norm):
                result.add(extra)
    return sorted(result)

class Claims:
    def __init__(self,directory):
        directory.mkdir(parents=True,exist_ok=True)
        self.path=directory/"writers.sqlite3"
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute("""CREATE TABLE IF NOT EXISTS claims(task TEXT PRIMARY KEY,thread TEXT,repo TEXT,tree TEXT,
                       scope TEXT,head TEXT,created TEXT,token_hash TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS pending_scopes(task TEXT PRIMARY KEY,
                       requested TEXT NOT NULL, observed TEXT NOT NULL)""")

    @staticmethod
    def conflicts(db, repo, tree, scope, exclude=None):
        conflicts = []
        for other, work, paths in db.execute("SELECT task,tree,scope FROM claims WHERE repo=?", (repo,)):
            if other == exclude:
                continue
            held = json.loads(paths)
            if work == tree or any(paths_overlap(h, s) for h in held for s in scope):
                conflicts.append(other)
        return conflicts

    def waiting(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN")
            rows = db.execute(
                """SELECT c.task,c.thread,c.repo,c.tree,p.requested,p.observed
                FROM pending_scopes p JOIN claims c ON c.task=p.task ORDER BY p.observed"""
            ).fetchall()
            result = []
            for task, thread, repo, tree, encoded, observed in rows:
                files = json.loads(encoded)
                result.append(
                    dict(
                        task=task,
                        thread=thread,
                        tree=tree,
                        requested=files,
                        observed=observed,
                        holders=self.conflicts(db, repo, tree, files, task),
                    )
                )
            return result

    def listing(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.row_factory = sqlite3.Row
            rows = [dict(x) for x in db.execute("SELECT task,thread,repo,tree,scope,head,created FROM claims ORDER BY created")]
        for r in rows:
            r["scope"] = json.loads(r["scope"])
        return rows

    def acquire(self, root, thread, task, files):
        if not all(isinstance(x, str) and 1 <= len(x) <= 160 for x in (thread, task)):
            raise ValueError("請指定聊天室與任務 ID")
        repo, tree = identity(root)
        scope = normalize(files, root=Path(root))
        head = git(tree, "rev-parse", "HEAD")
        token = secrets.token_hex(32)
        with closing(sqlite3.connect(self.path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM claims WHERE task=?", (task,)).fetchone():
                raise ValueError("任務已有寫入鎖")
            conflicts = self.conflicts(db, repo, tree, scope)
            if conflicts:
                raise ValueError("寫入範圍衝突：" + ", ".join(conflicts))
            db.execute("DELETE FROM pending_scopes WHERE task=?", (task,))
            db.execute(
                "INSERT INTO claims VALUES(?,?,?,?,?,?,?,?)",
                (task, thread, repo, tree, json.dumps(scope), head, now(), hashlib.sha256(token.encode()).hexdigest()),
            )
        return token

    def extend(self, task, token, files, *, thread=None, tree=None):
        hashed = hashlib.sha256(token.encode()).hexdigest()
        with closing(sqlite3.connect(self.path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT thread,repo,tree,scope FROM claims WHERE task=? AND token_hash=?", (task, hashed)).fetchone()
            if not row:
                raise ValueError("找不到符合的持鎖者")
            held_thread, repo, held_tree, existing = row
            if thread is not None and thread != held_thread:
                raise ValueError("聊天室與持鎖者不符")
            if tree is not None and os.path.normcase(str(Path(tree).resolve())) != held_tree:
                raise ValueError("工作樹與持鎖者不符")
            tree_root = Path(held_tree)
            requested = normalize(files, root=tree_root if tree_root.exists() else None)
            merged = sorted(set(json.loads(existing)) | set(requested))
            scope = ["*"] if "*" in merged else normalize(merged, root=tree_root if tree_root.exists() else None)
            blockers = self.conflicts(db, repo, held_tree, scope, task)
            prior = db.execute("SELECT requested FROM pending_scopes WHERE task=?", (task,)).fetchone()
            pending = set(json.loads(prior[0])) if prior else set()
            if blockers:
                pending.update(requested)
            else:
                db.execute("UPDATE claims SET scope=? WHERE task=?", (json.dumps(scope), task))
                pending.difference_update(scope)
                if "*" in scope:
                    pending.clear()
            if pending:
                remaining = ["*"] if "*" in pending else normalize(sorted(pending), root=tree_root if tree_root.exists() else None)
                db.execute(
                    """INSERT INTO pending_scopes VALUES(?,?,?) ON CONFLICT(task) DO UPDATE
                    SET requested=excluded.requested,observed=excluded.observed""",
                    (task, json.dumps(remaining), now()),
                )
            else:
                db.execute("DELETE FROM pending_scopes WHERE task=?", (task,))
        if blockers:
            raise ValueError("寫入範圍衝突：" + ", ".join(blockers))

    def release(self, task, token, *, thread=None, tree=None):
        hashed = hashlib.sha256(token.encode()).hexdigest()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT thread,tree FROM claims WHERE task=? AND token_hash=?", (task, hashed)).fetchone()
            if not row:
                raise ValueError("找不到符合的持鎖者")
            held_thread, held_tree = row
            if thread is not None and thread != held_thread:
                raise ValueError("聊天室與持鎖者不符")
            if tree is not None and os.path.normcase(str(Path(tree).resolve())) != held_tree:
                raise ValueError("工作樹與持鎖者不符")
            db.execute("DELETE FROM claims WHERE task=? AND token_hash=?", (task, hashed))
            db.execute("DELETE FROM pending_scopes WHERE task=?", (task,))
def location():
    if os.environ.get("EGG_CLAIMS_DIR"):
        return Path(os.environ["EGG_CLAIMS_DIR"])
    root = Path(__file__).resolve().parents[1]
    try:
        common = Path(git(root, "rev-parse", "--path-format=absolute", "--git-common-dir")).resolve()
        if common.name.casefold() == ".git":
            return common.parent / ".local" / "writer-claims"
    except (OSError, ValueError, RuntimeError):
        pass
    return (root.parent if root.parent.name == ".local" else root / ".local") / "writer-claims"


def legacy_local_claims(root=None):
    """Read-only check for active claims left in a worktree-local writer-claims directory."""
    base = Path(root).resolve() if root else Path(__file__).resolve().parents[1]
    local_dir = (base / ".local" / "writer-claims").resolve()
    local_db = local_dir / "writers.sqlite3"
    central_db = (location() / "writers.sqlite3").resolve()
    if local_db == central_db or not local_db.is_file():
        return []
    try:
        with closing(sqlite3.connect(f"file:{local_db}?mode=ro", uri=True, timeout=2)) as db:
            db.row_factory = sqlite3.Row
            rows = [dict(x) for x in db.execute("SELECT task,thread,repo,tree,scope,head,created FROM claims ORDER BY created")]
        for r in rows:
            r["scope"] = json.loads(r["scope"])
            r["legacyPath"] = str(local_dir)
        return rows
    except (OSError, sqlite3.Error, ValueError):
        return []
