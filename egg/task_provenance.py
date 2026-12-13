# SPDX-License-Identifier: Apache-2.0
"""Keep the original project, scoped bytes and actual Agent skill inputs attached to a task."""
import hashlib
import json
from pathlib import Path
import uuid

from .project_lock import project_key
from .workspace import git, safe_target


def file_state(source, name):
    file=safe_target(source,name)
    if not file.exists():
        return {"file":name,"sha256":None}
    if not file.is_file():
        raise ValueError("授權路徑不是一般檔案")
    with file.open("rb") as stream:
        content=stream.read(96001)
    if len(content)>96000:
        raise ValueError("授權檔案已超出快照大小上限")
    return {"file":name,"sha256":hashlib.sha256(content).hexdigest()}


def capture(source, head, snapshot, names):
    entries=[file_state(snapshot,name) for name in names]
    status=git(source,"status","--porcelain","--untracked-files=all","--",*[":(literal)"+name for name in names])
    if entries!=[file_state(source,name) for name in names] or git(source,"rev-parse","HEAD")!=head:
        raise ValueError("複製期間專案或授權檔案已變更，請重新建立任務")
    return {"root":str(source.resolve()),"repo":project_key(source),"head":head,
            "snapshotHead":git(snapshot,"rev-parse","HEAD"),"scopeStatus":status,"files":entries}


def compare(origin, root):
    root=Path(root).resolve()
    if project_key(root)!=origin["repo"]:
        raise ValueError("任務與目前工作樹屬於不同的 Git 專案")
    head=git(root,"rev-parse","HEAD")
    current=[file_state(root,row["file"]) for row in origin["files"]]
    if git(root,"rev-parse","HEAD")!=head:
        raise ValueError("核對期間工作樹提交變更")
    return {"root":str(root),"head":head,"sameCommit":head==origin["head"],"filesMatch":current==origin["files"],
            "differentFiles":[row["file"] for row,original in zip(current,origin["files"]) if row!=original]}


def task_receipt(db, task):
    row=db.execute("SELECT id,status FROM tasks WHERE id=?",(task,)).fetchone()
    if not row:raise ValueError("找不到指定開發任務")
    setting=db.execute("SELECT value FROM settings WHERE key=?",("workspace-"+task,)).fetchone()
    origin=None
    if setting:
        source=db.execute("SELECT value FROM settings WHERE key=?",("linked-origin-"+json.loads(setting[0]),)).fetchone()
        if source:origin=json.loads(source[0])
    tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    role=db.execute("SELECT flow,role FROM workflow_steps WHERE task=?",(task,)).fetchone() if "workflow_steps" in tables else None
    rooms=[r[0] for r in db.execute("SELECT room FROM room_handoffs WHERE task=? ORDER BY room",(task,))] if "room_handoffs" in tables else []
    calls=[]
    if "agent_calls" in tables:
        calls=[dict(r) for r in db.execute("""SELECT id,agent,phase,machine,cwd,state,requestedModel,model,
                requestedEffort,effort,started,finished FROM agent_calls WHERE source='task' AND source_id=? ORDER BY id""",(task,))]
    for call in calls:
        call["skills"]=[dict(r) for r in db.execute("""SELECT name,version,input_digest,included,characters FROM agent_skill_inputs
                                                       WHERE call_id=? ORDER BY name""",(call["id"],))]
        if "agent_skill_routes" in tables:
            routes={row["name"]:json.loads(row["rule"]) for row in db.execute(
                "SELECT name,rule FROM agent_skill_routes WHERE call_id=?",(call["id"],))}
            for skill in call["skills"]:
                if skill["name"] in routes:skill["projectRule"]=routes[skill["name"]]
    attempts=[]
    for event in db.execute("SELECT agent,phase,body,created FROM attempts WHERE task=? ORDER BY id",(task,)):
        body=json.loads(event["body"])
        attempts.append({"agent":event["agent"],"phase":event["phase"],"observed":event["created"],
                         **({"inputFiles":body["inputFiles"]} if "inputFiles" in body else {}),
                         "head":body.get("head"),"checks":body.get("checks"),"ok":body.get("ok")})
    review=None
    if "native_review_jobs" in tables:
        item=db.execute("SELECT packet FROM native_review_jobs WHERE task=?",(task,)).fetchone()
        if item:review=json.loads(item["packet"])
    from .followups import summary
    followup=db.execute("SELECT value FROM settings WHERE key=?",("followup-"+task,)).fetchone()
    continuation=summary(json.loads(followup[0])) if followup else None
    if continuation and origin:
        origin={**origin,"files":[r for r in origin["files"] if r["file"] in continuation["scope"]]}
    return {"task":task,"state":row["status"],"origin":origin,"rooms":rooms,"role":dict(role) if role else None,
            **({"followup":continuation} if continuation else {}),
            **({"nativeReview":review} if review else {}),
            "calls":calls,"attempts":attempts}


def compare_task(receipt,root):
    checked=compare(receipt["origin"],root)
    if not receipt.get("followup"):return checked
    scope=receipt["followup"]["scope"]
    recorded=next((a.get("inputFiles") for a in reversed(receipt["attempts"]) if a["ok"] and a["phase"]=="answer"),None)
    current={}
    for name in scope:
        path=safe_target(Path(root),name)
        if not path.exists():current[name]=None
        else:
            if not path.is_file() or path.stat().st_size>96000:raise ValueError("檔案不在可核對的文字範圍")
            current[name]=hashlib.sha256(path.read_text("utf8").encode()).hexdigest()
    checked["followupInputsMatch"]=current==recorded
    checked["filesMatch"] &= checked["followupInputsMatch"]
    return checked


def attached(store, task, root):
    with store.db() as db:
        db.execute("BEGIN")
        receipt=task_receipt(db,task)
    origin=receipt["origin"]
    if not origin or Path(origin["root"]).resolve()!=Path(root).resolve():
        raise ValueError("此任務缺少目前工作樹的原始專案快照")
    if receipt["state"] in ("queued","running","handoff_pending") or not receipt["calls"]:
        raise ValueError("任務尚無可交接的已結束呼叫")
    checked=compare_task(receipt,root)
    if not checked["filesMatch"]:
        raise ValueError("目前授權檔案已與任務快照不同")
    return receipt


class ReviewDispatch:
    def __init__(self,engine,queue):
        self.engine=engine
        self.queue=queue

    def start(self,tid:str,data:dict):
        agent=data.get("agent","ollama")
        if agent not in self.engine.providers.IDS:raise ValueError("請選擇已登錄的 Agent")
        profile={k:data[k] for k in ("model","effort") if data.get(k)}
        if any(not isinstance(v,str) for v in profile.values()):raise ValueError("模型或推理強度格式無效")
        store=self.engine.store
        with self.engine.lock:
            proof=self.queue.verify(tid,data)
            witness=proof["original"]
            task=witness.get("taskEvidence")
            if not proof["verified"] or not witness.get("receivedFrom") or not task:
                raise ValueError("請先接收並核對附有開發任務的交接")
            revision=proof["revision"]
            jobs=store.rows("SELECT * FROM native_review_jobs WHERE revision=?",(revision,))
            if jobs:
                job=jobs[0]
                if agent!=job["agent"]:raise ValueError("此交接版本已指定其他復核 Agent")
                packet=json.loads(job["packet"])
                if profile and profile!=packet.get("profile",{}):raise ValueError("此交接版本已保留其他模型設定")
                profile=packet.get("profile",{})
                if store.tasks(job["task"]):return {"task":job["task"],"replayed":True}
                key=job["workspace"]
                ident=job["task"]
                old=store.setting("linked-origin-"+key,None)
                if not old or old["head"]!=proof["current"]["commit"]:
                    key,_=self.engine.rooms.project_snapshot(proof["worktree"],packet["files"])
                    fresh=store.setting("linked-origin-"+key,None)
                    if not fresh or fresh["files"]!=task["origin"]["files"] or fresh["head"]!=proof["current"]["commit"]:
                        raise ValueError("重新建立接手快照時來源已變更")
                    packet.setdefault("initialReceiverHead",packet["receiverHead"])
                    packet["receiverHead"]=fresh["head"]
                    store.change("UPDATE native_review_jobs SET workspace=?,packet=? WHERE revision=? AND task=?",
                                 (key,json.dumps(packet),revision,ident))
            else:
                if profile:
                    from .discussion import validate_choice
                    current=next((s for s in self.engine.provider_states() if s["id"]==agent),{"id":agent})
                    validate_choice(agent,current,profile)
                names=[r["file"] for r in task["origin"]["files"]]
                key,_=self.engine.rooms.project_snapshot(proof["worktree"],names)
                origin=store.setting("linked-origin-"+key,None)
                if origin["files"]!=task["origin"]["files"] or origin["head"]!=proof["current"]["commit"]:
                    raise ValueError("建立接手快照時來源已變更")
                report=store.path/"verification.json"
                regression=None
                if report.is_file():
                    raw=report.read_bytes()
                    measured=json.loads(raw)
                    regression={k:measured.get(k) for k in ("created","status","summary")}
                    regression["sha256"]=hashlib.sha256(raw).hexdigest()
                packet={"thread":tid,"revision":revision,"goalHash":proof["goalHash"],"goalCreated":proof["goalCreated"],
                        **({"profile":profile} if profile else {}),
                        "sourceTask":task["task"],"role":task["role"] or (task.get("followup") or {}).get("role"),"sourceHead":task["origin"]["head"],
                        "receiverHead":origin["head"],"regression":regression,"evidence":witness["sha256"],
                        "skills":[{"agent":call["agent"],"phase":call["phase"],**s} for call in task["calls"] for s in call["skills"]],
                        "progress":proof["progress"],"next":proof["next"],"files":names}
                ident=uuid.uuid4().hex[:16]
                with store.db() as db:
                    db.execute("BEGIN IMMEDIATE")
                    _,scope=self.queue.scope(db,tid,data)
                    latest=db.execute("""SELECT max(id) FROM native_handoffs WHERE thread=? AND project=? AND goal_hash=?
                                         AND goal_created=?""",scope).fetchone()[0]
                    if latest!=revision:raise ValueError("派發前交接版本已變更")
                    db.execute("INSERT INTO native_review_jobs VALUES(?,?,?,?,?)",(revision,ident,agent,key,json.dumps(packet)))
            origin=store.setting("linked-origin-"+key,None)
            if not origin or origin["files"]!=task["origin"]["files"] or origin["head"]!=proof["current"]["commit"]:
                raise ValueError("待派發的接手快照與當前工作樹不同")
            snapshot=store.path/"linked"/key/"project"
            if (not snapshot.is_dir() or git(snapshot,"rev-parse","HEAD")!=origin["snapshotHead"]
                    or [file_state(snapshot,name) for name in packet["files"]]!=origin["files"]):
                raise ValueError("隔離快照的提交或檔案已變更")
            instructions={**packet,"skills":packet["skills"][:8],"totalSkillReceipts":len(packet["skills"])}
            prompt=("請依 egg-ai-handoff 復核接手前的工作。依授權檔案及下列紀錄，回覆來源任務 ID、"
                    "已核對的專案檔案內容，以及下一步可執行的工作。區分控制中心回歸與來源專案測試。\n"+
                    json.dumps(instructions,ensure_ascii=False))
            self.engine.submit({"mode":"chat","agents":[agent],"scope":packet["files"],"prompt":prompt},
                               workspace_key=key,source_project=origin["repo"],reserved_id=ident,role_input=packet,
                               profile=profile or None)
        return {"task":ident,"replayed":False}
