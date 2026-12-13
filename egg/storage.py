# SPDX-License-Identifier: Apache-2.0
"""Local journal, immutable per-attempt evidence and human-readable handoffs."""
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def now():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def encoded(value):
    return json.dumps(value, ensure_ascii=False)


class Store:
    def __init__(self, directory):
        self.path = Path(directory)
        self.path.mkdir(parents=True, exist_ok=True)
        self.file = self.path / "egg.db"
        self.lock = threading.RLock()
        with self.db() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS tasks (
                  id TEXT PRIMARY KEY, prompt TEXT, mode TEXT, agents TEXT, scope TEXT,
                  depends TEXT, status TEXT, result TEXT, created TEXT, parent TEXT, branch TEXT);
                CREATE TABLE IF NOT EXISTS logs (
                  id INTEGER PRIMARY KEY, task TEXT, agent TEXT, line TEXT, created TEXT);
                CREATE INDEX IF NOT EXISTS log_task ON logs(task,id);
                CREATE TABLE IF NOT EXISTS attempts (
                  id INTEGER PRIMARY KEY, task TEXT, agent TEXT, phase TEXT, body TEXT, created TEXT);
                CREATE TABLE IF NOT EXISTS memory (
                  id INTEGER PRIMARY KEY, kind TEXT, body TEXT, created TEXT);
                CREATE TABLE IF NOT EXISTS memory_receipts(receipt TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
            """)

    @contextmanager
    def db(self):
        conn = sqlite3.connect(self.file, timeout=20)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def rows(self, sql, args=()):
        with self.db() as conn:
            return [dict(r) for r in conn.execute(sql,args)]

    def change(self, sql, args=()):
        with self.db() as conn:
            return conn.execute(sql,args).rowcount

    def tasks(self, ident=None):
        sql = ("SELECT t.*, CASE WHEN p.value='\"important\"' THEN 'important' ELSE 'normal' END AS priority "
               "FROM tasks t LEFT JOIN settings p ON p.key='task-priority-' || t.id")
        sql += " WHERE t.id=?" if ident else " ORDER BY t.rowid DESC"
        rows = self.rows(sql,(ident,) if ident else ())
        for r in rows:
            for key in ("agents","scope","depends"):
                r[key] = json.loads(r[key])
        return rows

    def task(self, ident):
        rows = self.tasks(ident)
        if not rows:
            raise ValueError("找不到任務")
        return rows[0]

    def log(self, ident, agent, line):
        self.change("INSERT INTO logs(task,agent,line,created) VALUES (?,?,?,?)",
                    (ident, agent, str(line)[:8000], now()))

    def attempt(self, ident, agent, phase, result):
        self.change("INSERT INTO attempts(task,agent,phase,body,created) VALUES (?,?,?,?,?)",
                    (ident, agent, phase, encoded(result), now()))

    def remember(self, kind, body, *, receipt=None):
        from .discussion import clean
        kind,body=clean(kind),clean(body)
        with self.lock:
            with self.db() as db:
                if receipt is None or db.execute("INSERT OR IGNORE INTO memory_receipts VALUES(?)",(receipt,)).rowcount:
                    db.execute("INSERT INTO memory(kind,body,created) VALUES (?,?,?)",(kind,body,now()))
            self.export_memory()

    def export_memory(self):
        with self.lock:
            rows = self.rows("SELECT * FROM memory ORDER BY id")
            self.export("memory.json",rows)
            self.export("memory.md","\n\n".join(f"## {r['kind']} · {r['created']}\n\n{r['body']}" for r in rows))

    def export(self, name, value):
        target = self.path / name
        target.parent.mkdir(parents=True,exist_ok=True)
        with self.lock:
            tmp = target.with_suffix(target.suffix+".tmp")
            tmp.write_text(value if isinstance(value,str) else json.dumps(value,ensure_ascii=False,indent=2),encoding="utf8")
            tmp.replace(target)

    def detail(self, ident):
        task = self.task(ident)
        attempts = self.rows("SELECT * FROM attempts WHERE task=? ORDER BY id",(ident,))
        for attempt in attempts:
            attempt.update(json.loads(attempt.pop("body")))
        diff = self.path/"runs"/ident/"changes.diff"
        return dict(task=task,logs=self.rows("SELECT * FROM logs WHERE task=? ORDER BY id",(ident,)),
                    attempts=attempts,diff=diff.read_text(encoding="utf8") if diff.exists() else "")

    def task_provenance(self,ident:str):
        from .task_provenance import task_receipt
        with self.db() as db:
            db.execute("BEGIN")
            return task_receipt(db,ident)

    def setting(self, key, default):
        values = self.rows("SELECT value FROM settings WHERE key=?",(key,))
        return json.loads(values[0]["value"]) if values else default

    def configure(self, key, value):
        self.change("INSERT INTO settings VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (key,encoded(value)))

