# SPDX-License-Identifier: Apache-2.0
"""Typed options and provider-reported capabilities for tool-restricted chat sessions."""
import base64
from contextvars import ContextVar
import io
import json
from pathlib import Path
import re
import subprocess
import threading
import time
import zipfile
import xml.etree.ElementTree as ET

ACTIVE = ContextVar("discussion_options", default=None)
TASK_QUOTA_RESERVE = ContextVar("task_quota_reserve", default=0)
PEER_INCLUDED_ONLY = ContextVar("peer_included_only", default=False)
UNKNOWN_QUOTA_ADMISSION = ContextVar("unknown_quota_admission", default=None)
_catalog_lock=threading.Lock()
_claude_cache=(0,{})
SECRET = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)|\b(?:sk-[\w-]{10,}|gh[pousr]_[\w-]{12,}|github_pat_[\w-]+|AIza[\w-]{25,}|ya29\.[\w.-]+|4/0A[\w-]+|eyJ[\w-]+\.[\w-]+\.[\w-]+)|(?:\b(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|client[_ -]?secret|password|authorization|oauth[_ -]?secret)\b[\"']?\s*[:=]\s*[\"']?(?:Bearer\s+)?[^\s,\"'}]+|\bBearer\s+[\w./+-]{6,})",re.I)

def clean(value):
    value=SECRET.sub("[已遮蔽]",value)
    value=re.sub(r"(?i)(?:\btoken|\b[\w-]+[_-](?:token|secret|password|api[_-]?key))[\"']?\s*[:=]\s*[\"']?[^\s,\"'}&]+","[已遮蔽]",value)
    return re.sub(r"(?i)\b(?:xox[baprs]-[a-z0-9-]{8,}|AKIA[A-Z0-9]{16}|sk_live_[a-z0-9]{12,})","[已遮蔽]",value)

def text(value,limit,empty=False):
    if not isinstance(value,str) or len(value)>limit or (not empty and not value.strip()):
        raise ValueError("文字長度或格式不符")
    return clean(value.strip())

def catalog(state):
    ids=state.get("models") or []
    metadata={}
    if state["id"]=="codex":
        try:
            data=json.loads((Path.home()/".codex/models_cache.json").read_bytes())
            metadata={x["slug"]:x for x in data.get("models",[]) if x.get("slug")}
        except (OSError,ValueError,TypeError):
            pass
    result=dict(state.get("model_details") or {})
    for name in ids:
        if name in result:continue
        m=metadata.get(name,{})
        result[name]={"efforts":[x["effort"] for x in m.get("supported_reasoning_levels",[]) if x.get("effort")],
                      "image":"image" in m.get("input_modalities",[]),"context":m.get("context_window")}
        if state["id"]=="antigravity" and state.get("version")=="1.5.16" and name=="gemini-3.8-flash-low":
            result[name]["image"]=True
    return result

def claude_catalog(cmd,env,cwd):
    """Read the installed CLI's initialization response; this sends no user/model turn."""
    global _claude_cache
    with _catalog_lock:
        observed,cache=_claude_cache
        if time.monotonic()-observed<120:return cache
        result={}
        args=["-p","--safe-mode","--restricted","--tools","","--strict-mcp-config","--no-session-persistence",
              "--input-format","stream-json","--output-format","stream-json","--verbose"]
        request={"type":"control_request","request_id":"egg-capabilities","request":{"subtype":"initialize"}}
        try:
            run=subprocess.run(cmd+args,input=(json.dumps(request)+"\n").encode(),env=env,cwd=cwd,
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=8,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
            for line in run.stdout.splitlines() if not run.returncode else []:
                obj=json.loads(line)
                if obj.get("type")!="control_response":continue
                reply=obj.get("response",{})
                if reply.get("request_id")!="egg-capabilities":continue
                for model in (reply.get("response") or {}).get("models",[]):
                    for name in (model.get("value"),model.get("resolvedModel")):
                        if not isinstance(name,str) or not re.fullmatch(r"[\w.\[\]-]{1,100}",name):continue
                        levels=model.get("supportedEffortLevels",[]) if model.get("supportsEffort") else []
                        result[name]={"efforts":[x for x in levels if isinstance(x,str) and re.fullmatch("[a-z]+",x)],
                                      "image":name=="claude-opus-5-5","context":None}
        except (OSError,ValueError,TypeError,subprocess.SubprocessError):
            result={}
        _claude_cache=(time.monotonic(),result)
        return result

def validate_choice(agent,state,profile,image=False):
    models=catalog(state)
    model=profile.get("model","")
    effort=profile.get("effort","")
    if model and model not in models: raise ValueError("模型已不可用，請重新選擇")
    if effort and effort not in models.get(model,{}).get("efforts",[]): raise ValueError("該模型沒有可驗證的推理強度")
    if image and not models.get(model,{}).get("image"): raise ValueError("此附件需要選擇已驗證支援圖片的模型")
    if profile.get("web") and agent not in {"codex","claude"}: raise ValueError("此連接器未開放唯讀網路搜尋")

def attachment(item):
    if not item:return None
    if not isinstance(item,dict):raise ValueError("附件格式無效")
    name=text(item.get("name"),120)
    suffix=Path(name).suffix.lower()
    try: raw=base64.b64decode(item.get("data",""),validate=True)
    except (ValueError,TypeError):raise ValueError("附件編碼無效") from None
    if not 0<len(raw)<=900000:raise ValueError("附件大小須介於 1 byte 與 900 KB 之間")
    if suffix in (".png",".jpg",".jpeg"):
        if not (suffix==".png" and raw.startswith(b"\x89PNG\r\n\x1a\n") or suffix in (".jpg",".jpeg") and raw.startswith(b"\xff\xd8\xff")):
            raise ValueError("圖片格式不符")
        return {"name":name,"image":base64.b64encode(raw).decode(),"suffix":suffix}
    if suffix==".docx":
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                entry=archive.getinfo("word/document.xml")
                if entry.file_size>2000000: raise ValueError("文件過大")
                xml=archive.read(entry)
                if b"<!DOCTYPE" in xml.upper() or b"<!ENTITY" in xml.upper():raise ValueError("不支援文件實體宣告")
                value=" ".join(n.text or "" for n in ET.fromstring(xml).iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t"))
        except (zipfile.BadZipFile,KeyError,ET.ParseError):raise ValueError("無法讀取文件") from None
    elif suffix in (".txt",".md",".csv",".json",".py",".js",".html",".yaml",".log"):
        try:value=raw.decode("utf-8-sig")
        except UnicodeError:raise ValueError("文字附件需為 UTF-8") from None
    else:raise ValueError("此格式尚無可驗證的讀取方式")
    return {"name":name,"text":text(value,48000)}

def options_for(agent,argv,scratch):
    opt=ACTIVE.get()
    if not opt:return argv
    if agent=="gemini":raise ValueError("Gemini 個人會員未開放聊天室")
    flags=[]
    if opt.get("model"): flags+=["--model",opt["model"]]
    if opt.get("effort"):
        if agent=="codex":flags+=["-c","model_reasoning_effort="+json.dumps(opt["effort"])]
        elif agent=="claude":flags+=["--effort",opt["effort"]]
        else:raise ValueError("推理強度未驗證")
    if opt.get("image") and agent!="claude":
        if agent!="codex":raise ValueError("圖片輸入未驗證")
        f=Path(scratch)/("attachment"+opt["image"]["suffix"])
        f.write_bytes(base64.b64decode(opt["image"]["image"],validate=True))
        flags+=["--image",str(f)]
    if agent=="codex":
        if opt.get("isolatedRoom"):flags.append("--skip-git-repo-check")
        for feature in ("unified_exec","computer_use"):
            flags+=["--disable",feature]
        return argv[:-1]+flags+argv[-1:]
    if agent=="claude":
        flags+=["--include-partial-messages"]
        if opt.get("web"):
            argv[argv.index("--tools")+1]="WebSearch"
            flags+=["--allowedTools","WebSearch"]
    if agent=="antigravity":
        index=argv.index("--settings")+1
        settings=json.loads(argv[index])
        settings["permissions"]={"deny":[key+"(*)" for key in ("command","read_file","write_file","read_url","execute_url","mcp")]}
        argv[index]=json.dumps(settings)
    return argv+flags
