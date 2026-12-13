# SPDX-License-Identifier: Apache-2.0
"""Safe text proposals in independent Git worktrees. Never run generated programs."""
import ast
import json
import os
import re
import subprocess
import threading
from pathlib import Path, PureWindowsPath

SAFE_TEXT = {".md",".txt",".json",".py",".html",".css",".js",".ts",".csv",".yaml",".yml"}
SAFE_PART = re.compile(r"[\w][\w .-]{0,95}\Z",re.UNICODE)


def git(path, *args):
    result = subprocess.run(["git","-c","core.hooksPath=NUL","-c","core.autocrlf=false",
        "-c","core.quotepath=false","-c","user.name=EGG AI OS","-c","user.email=egg@localhost","-c","commit.gpgSign=false",
        "-C",str(path),*args],capture_output=True,encoding="utf8",errors="replace",timeout=60,
        env={k:v for k,v in os.environ.items() if not k.upper().startswith("GIT_")},
        creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    if result.returncode:
        raise ValueError(result.stderr.strip() or "Git 操作失敗")
    return result.stdout.rstrip("\n")


def valid_path(name):
    if not isinstance(name,str) or len(name)>200 or "\\" in name or not name:
        raise ValueError("請提供專案內的相對檔名")
    parts = name.split("/")
    if any(not SAFE_PART.fullmatch(p) or PureWindowsPath(p).is_reserved() or p.endswith((" ",".")) for p in parts):
        raise ValueError("檔名包含保留名稱或不允許的路徑")
    if Path(name).suffix.lower() not in SAFE_TEXT:
        raise ValueError("此版本支援文字原始碼與文件")
    return name


def safe_target(root,name):
    path = root / valid_path(name)
    for p in (path,*path.parents):
        if p == root:
            break
        if p.is_symlink() or p.is_junction() or (p.exists() and p.is_file() and p.stat().st_nlink>1):
            raise ValueError("不接受指向工作樹外的連結")
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("路徑超出工作樹")
    return path


class Workspace:
    def __init__(self, state):
        self.base = state / "project"
        self.trees = state / "worktrees"
        self.lock = threading.RLock()
        self.base.mkdir(parents=True,exist_ok=True)
        self.trees.mkdir(exist_ok=True)
        if not (self.base/".git").exists():
            if any(self.base.iterdir()):
                raise ValueError("專案工作區已有尚未納管的檔案")
            git(self.base,"init","-b","main")
            (self.base/"README.md").write_text("# EGG 開發工作區\n",encoding="utf8")
            git(self.base,"add","README.md")
            git(self.base,"commit","-m","Initialize managed project")

    def status(self):
        with self.lock:
            return {"head":git(self.base,"rev-parse","HEAD"),"status":git(self.base,"status","--short"),
                    "directory":str(self.base)}

    def checkout(self, ident, stage, base):
        branch = f"egg/{ident}/{stage}"
        tree = self.trees/f"{ident}-{stage}"
        with self.lock:
            git(self.base,"worktree","add","-b",branch,str(tree),base)
        return tree,branch

    def context(self,tree,scope):
        files={}
        for name in scope:
            path=safe_target(tree,name)
            if path.exists() and (not path.is_file() or path.stat().st_size>96000):
                raise ValueError("範圍內檔案過大或不是文字檔")
            files[name]=path.read_text(encoding="utf8") if path.exists() else None
        if sum(len(s or "") for s in files.values())>160000:
            raise ValueError("請縮小單次任務範圍")
        return files

    def propose(self, tree, scope, answer):
        raw=answer.strip()
        if raw.startswith(("\x60\x60\x60json\n","\x60\x60\x60\n")) and raw.endswith("\x60\x60\x60"):
            raw=raw.split("\n",1)[1].rsplit("\x60\x60\x60",1)[0]
        proposal=json.loads(raw)
        files=proposal.get("files")
        if not isinstance(files,dict) or not files or not set(files)<=set(scope):
            raise ValueError("提案包含範圍外檔案或缺少 files")
        if not all(isinstance(v,str) and len(v)<=96000 and "\0" not in v for v in files.values()):
            raise ValueError("檔案內容必須為受限長度文字")
        targets={name:safe_target(tree,name) for name in files}
        results=[]
        for name,path in targets.items():
            data=files[name]
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(data.encode("utf8"))
            try:
                ext=path.suffix.lower()
                if ext==".py":
                    ast.parse(data,filename=name)
                    check="Python AST"
                elif ext==".json":
                    json.loads(data)
                    check="JSON"
                elif ext==".js":
                    parsed=subprocess.run(["node","--check","--input-type=module"],input=data,text=True,
                                          encoding="utf8",capture_output=True,timeout=15,
                                          creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
                    if parsed.returncode:
                        raise ValueError(parsed.stderr[:2000])
                    check="Node.js syntax"
                else:
                    results.append(dict(file=name,status="SKIPPED",check="此格式未配置語意測試"))
                    continue
                results.append(dict(file=name,status="PASS",check=check))
            except (ValueError,SyntaxError,OSError,subprocess.TimeoutExpired) as exc:
                results.append(dict(file=name,status="FAIL",check=str(exc)))
        git(tree,"add","--",*files)
        diff=git(tree,"diff","--cached","--no-ext-diff","--no-textconv","--")
        return diff,results

    def merge(self,branch,expected):
        with self.lock:
            if self.status()["status"]:
                raise ValueError("主工作區有未提交變更，已保留提案")
            if git(self.base,"rev-parse",branch)!=expected:
                raise ValueError("提案在審查後已有變更")
            if git(self.base,"rev-parse","HEAD")!=git(self.base,"rev-parse",expected+"^"):
                raise ValueError("主分支已移動，請以最新版本重新提出變更")
            git(self.base,"merge","--ff-only",expected)
            return git(self.base,"rev-parse","HEAD")

