# SPDX-License-Identifier: Apache-2.0
"""Acquire/list/release a cooperative claim using DPAPI-protected holder credentials on Windows."""
import argparse
import hashlib
import json
import os
from pathlib import Path
from egg.holder_store import load_protected_holder, save_protected_holder
from egg.writer_claims import Claims, location


def _binding(task: str, thread: str | None, tree: Path) -> str:
    return f"{task}|{thread or ''}|{os.path.normcase(str(tree.resolve()))}"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=["acquire", "list", "release", "extend", "waiting"])
    p.add_argument("--tree", type=Path, default=Path.cwd())
    p.add_argument("--thread")
    p.add_argument("--task")
    p.add_argument("--files", nargs="+")
    a = p.parse_args()
    db = Claims(location())
    if a.action == "list":
        print(json.dumps(db.listing(), ensure_ascii=True, indent=2))
        return
    if a.action == "waiting":
        print(json.dumps(db.waiting(), ensure_ascii=True, indent=2))
        return
    if not a.task:
        p.error("需要 --task")
    holder_dir = location() / "holders"
    holder_dir.mkdir(parents=True, exist_ok=True)
    handle = holder_dir / (hashlib.sha256(a.task.encode()).hexdigest() + ".json")
    resolved_tree = str(a.tree.resolve())
    binding = _binding(a.task, a.thread, a.tree)
    if a.action == "acquire":
        with handle.open("x", encoding="utf8"):
            pass
        try:
            token = db.acquire(a.tree, a.thread, a.task, a.files)
            save_protected_holder(
                handle,
                {"task": a.task, "thread": a.thread, "tree": resolved_tree},
                token,
                purpose="writer-claim",
                binding=binding,
            )
        except BaseException:
            if handle.exists():
                handle.unlink()
            raise
    else:
        info, token, _legacy = load_protected_holder(handle, purpose="writer-claim", binding=binding)
        if os.path.normcase(str(info.get("tree", ""))) != os.path.normcase(resolved_tree) or info.get("thread") != a.thread:
            raise ValueError("聊天室或工作樹不符")
        if a.action == "extend":
            db.extend(a.task, token, a.files)
        else:
            db.release(a.task, token)
            handle.unlink()
    print(a.action, a.task)


if __name__ == "__main__":
    main()
