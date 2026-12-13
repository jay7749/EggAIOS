# SPDX-License-Identifier: Apache-2.0
"""Stage task outcomes in SQLite before publishing evidence or releasing dependants."""
import sqlite3
import uuid

from .storage import now


class HandoffJournal:
    def __init__(self, engine):
        self.engine = engine
        self.store = engine.store
        with self.store.db() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS task_publications(
                task TEXT PRIMARY KEY, receipt TEXT NOT NULL, outcome TEXT NOT NULL,
                answer TEXT NOT NULL, created TEXT NOT NULL, published TEXT,
                attempts INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '')""")
            db.execute("""CREATE TABLE IF NOT EXISTS publication_errors(
                task TEXT NOT NULL, receipt TEXT NOT NULL, outcome TEXT NOT NULL, attempt INTEGER NOT NULL, phase TEXT NOT NULL,
                error_type TEXT NOT NULL, os_code INTEGER, observed TEXT NOT NULL,
                PRIMARY KEY(receipt,attempt))""")
            db.execute("CREATE INDEX IF NOT EXISTS publication_errors_by_task ON publication_errors(task)")

    def stage(self, ident, status, answer):
        """Caller owns the engine lock. Both writes must survive or neither may survive."""
        receipt = uuid.uuid4().hex
        with self.store.db() as db:
            db.execute("""INSERT INTO task_publications(task,receipt,outcome,answer,created)
                VALUES(?,?,?,?,?) ON CONFLICT(task) DO UPDATE SET receipt=excluded.receipt,
                outcome=excluded.outcome, answer=excluded.answer, created=excluded.created,
                published=NULL, attempts=0, error='' WHERE task_publications.published IS NOT NULL""",
                (ident, receipt, status, answer, now()))
            if db.execute("SELECT changes()").fetchone()[0] != 1:
                raise ValueError("此任務仍有待補寫的交接")
            db.execute("UPDATE tasks SET status='handoff_pending', result='正在保存交接證據' WHERE id=?", (ident,))
        return self.publish(ident, receipt)

    def summary(self, ident: str):
        rows = self.store.rows("""SELECT receipt,outcome,created,published,attempts,error
            FROM task_publications WHERE task=?""", (ident,))
        if not rows:
            return None
        summary = rows[0]
        summary["errors"] = self.store.rows("""SELECT receipt,outcome,attempt,phase,error_type,os_code,observed
            FROM publication_errors WHERE task=? ORDER BY rowid DESC LIMIT 30""", (ident,))
        return summary

    def publish(self, ident, receipt):
        with self.engine.lock:
            rows = self.store.rows("SELECT * FROM task_publications WHERE task=?", (ident,))
            if not rows or rows[0]["receipt"] != receipt:
                raise ValueError("交接版本已變更，請重新讀取")
            record = rows[0]
            if record["published"]:
                return True
            phase = "讀取任務證據"
            try:
                detail = self.store.detail(ident)
                task = detail["task"]
                if task["status"] != "handoff_pending":
                    raise ValueError("交接狀態與任務不符")
                task.update(status=record["outcome"], result=record["answer"])
                detail["provenance"]=self.store.task_provenance(ident)
                detail["provenance"]["state"]=task["status"]
                phase = "handoff.json"
                self.store.export(f"runs/{ident}/handoff.json", detail)
                phase = "handoff.md"
                self.store.export(f"runs/{ident}/handoff.md",
                    f"# {ident}\n\n{task['prompt']}\n\n狀態 {task['status']}\n\n{task['result']}\n\n工作樹、Git、測試與 Skills 證據見同目錄 JSON。\n")
                if hasattr(self.engine, "learning"):
                    phase = "技能經驗"
                    self.engine.learning.learn(detail)
                phase = "專案記憶"
                self.store.remember("任務交接",
                    f"{ident} · {task['status']} · {task['prompt'][:160]}\n{task['result'][:500]}", receipt=receipt)
                phase = "提交交接狀態"
                with self.store.db() as db:
                    db.execute("""UPDATE task_publications SET published=?,error='',attempts=attempts+1,answer=''
                        WHERE task=? AND receipt=?""", (now(), ident, receipt))
                    db.execute("UPDATE tasks SET status=?,result=? WHERE id=?", (task["status"],task["result"],ident))
            except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
                error = f"{phase} · {type(exc).__name__}"
                with self.store.db() as db:
                    db.execute("INSERT INTO publication_errors VALUES(?,?,?,?,?,?,?,?)",
                        (ident, receipt, record["outcome"], record["attempts"]+1, phase, type(exc).__name__,
                         getattr(exc,"winerror",None) or getattr(exc,"errno",None), now()))
                    db.execute("UPDATE task_publications SET attempts=attempts+1,error=? WHERE task=?", (error,ident))
                    db.execute("UPDATE tasks SET result=? WHERE id=?", ("待補寫交接證據 · "+error,ident))
                return False
            if hasattr(self.engine, "rooms"):
                # Room/exchange readers also reconcile committed states on their next poll.
                for ref in self.store.rows("SELECT room FROM room_handoffs WHERE task=?", (ident,)):
                    try:
                        self.engine.rooms.sync_handoffs(ref["room"])
                    except (OSError, ValueError, sqlite3.Error) as exc:
                        self.store.log(ident, "handoff", "聊天室同步待重試 · "+type(exc).__name__)
            return True

    def recover(self):
        for record in self.store.rows("SELECT task,receipt FROM task_publications WHERE published IS NULL ORDER BY created"):
            self.publish(record["task"], record["receipt"])

    def repair(self, ident: str, data: dict):
        with self.engine.lock:
            success = self.publish(ident, data.get("receipt"))
            if success:
                self.engine._schedule()
            return {"published":success, "publication":self.summary(ident)}
