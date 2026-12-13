# SPDX-License-Identifier: Apache-2.0
"""Create a read-only child from the actual parent response and its authorized Git revision."""
import hashlib
import re

from .storage import encoded
from .workspace import git


def has_commit(root,head):
    if not (root/".git").exists() or not isinstance(head,str) or not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})",head):
        return False
    try:return git(root,"rev-parse","--verify",head+"^{commit}")==head
    except ValueError:return False


def history(store,parent):
    saved=store.setting("followup-"+parent["id"],{})
    recent={"task":parent["id"],"prompt":parent["prompt"][:1400],"reply":parent["result"][:1800]}
    turns=[*saved.get("history",[]),recent][-8:]
    while len(turns)>1 and len(encoded(turns))>6500:
        turns.pop(0)
    return turns


def summary(packet):
    return {k:v for k,v in packet.items() if k!="history"} | {
        "turns":[row["task"] for row in packet["history"]],
        "historySha256":hashlib.sha256(encoded(packet["history"]).encode()).hexdigest()}


def documents(files,question):
    """Preserve document line breaks and locate literal labels the user quoted."""
    labels=[m[1] or m[2] for m in re.finditer(r'「([^」\n]{3,160})」|"([^"\n]{3,160})"',question)]
    parts=[]
    matches=[]
    for name,body in files.items():
        parts.append(f"授權檔案 {name}\n"+(body if body is not None else "（此版本沒有此檔案）"))
        for index,line in enumerate((body or "").splitlines(),1):
            if len(matches)<8 and any(label in line for label in labels):
                matches.append({"file":name,"line":index,"text":line[:1500]})
    return "\n\n".join(parts),matches


def submit(engine,ident,data):
    if set(data)-{"prompt","nonce"}:raise ValueError("追問沿用父任務的授權範圍及模型設定")
    nonce=data.get("nonce")
    if nonce is not None and (not isinstance(nonce,str) or not re.fullmatch(r"[a-zA-Z0-9_-]{16,80}",nonce)):
        raise ValueError("追問識別碼格式無效")
    with engine.lock:
        if nonce:
            existing=engine.store.setting(f"followup-request-{ident}:{nonce}",None)
            if existing:
                child=engine.store.task(existing)
                if child["prompt"]!=str(data.get("prompt","")).strip():raise ValueError("相同識別碼已用於另一個問題")
                return child
        detail=engine.store.detail(ident)
        parent=detail["task"]
        if parent["status"] not in {"completed","merged","awaiting_review"}:
            raise ValueError("請等待上一個回覆完成")
        attempts=[a for a in detail["attempts"] if a.get("ok") and a.get("head") and a.get("agent") in engine.providers.IDS]
        preferred=next((a for a in reversed(attempts) if a["phase"]=="answer"),None)
        chosen=preferred or next((a for a in attempts if a["agent"] in parent["agents"][:1]),None)
        chosen=chosen or next(iter(attempts),{})
        agents=[chosen["agent"]] if chosen else parent["agents"][:1]
        head=chosen.get("head")
        if parent["scope"] and not head:
            raise ValueError("父任務缺少可驗證的授權檔案提交")
        workspace=engine.store.setting("workspace-"+ident,"")
        base=engine.store.path/"linked"/workspace/"project" if workspace else engine.work.base
        if head and not has_commit(base,head):
            raise ValueError("無法核對父任務的提交")
        receipt=engine.store.task_provenance(ident)
        call=next((c for c in reversed(receipt["calls"]) if c["agent"]==chosen.get("agent")
                   and c["phase"]==chosen.get("phase") and c["cwd"]==chosen.get("cwd") and c["state"]=="completed"),{})
        original=engine.store.setting("followup-"+ident,{})
        role=receipt["role"] or (receipt.get("nativeReview") or {}).get("role") or original.get("role")
        profile={k:v for k,v in engine.store.setting("role-profile-"+ident,{}).items() if k in ("model","effort") and v}
        packet={"parent":ident,"head":head,"scope":parent["scope"],"role":role,"sourceCall":call.get("id"),
                "agent":agents[0] if agents else None,"history":history(engine.store,parent),
                "skills":[s for s in call.get("skills",[]) if s.get("projectRule")]}
        return engine.submit({"mode":"chat","prompt":data.get("prompt"),"scope":parent["scope"],"agents":agents,
                              "priority":parent["priority"]},parent=ident,profile=profile or None,
                             source_project=engine.store.setting("project-lock-"+ident,None),followup=packet,followup_nonce=nonce)
