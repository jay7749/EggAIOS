# SPDX-License-Identifier: Apache-2.0
"""Extra adapters. Registration supplies a catalog and a runner used by both engines."""
import http.client
import json
import os
import re
import socket
import threading
import time
from .discussion import ACTIVE, clean, validate_choice


def local_request(path, data=None, *, timeout=3, port=11434):
    with_connection=http.client.HTTPConnection("127.0.0.1",port,timeout=timeout)
    try:
        with_connection.request("GET" if data is None else "POST",path,
                                body=json.dumps(data) if data is not None else None,
                                headers={"Content-Type":"application/json"})
        response=with_connection.getresponse()
        if response.status!=200:raise OSError("Ollama status "+str(response.status))
        return json.loads(response.read(4000000))
    finally:with_connection.close()


class LocalOllama:
    def __init__(self, port=11434):
        self.port = port if type(port) is int and 1 <= port <= 65535 else None

    def probe(self):
        state=dict(id="ollama",installed=None,version=None,auth="local",ready=False,models=[],quota=None,
                   billing="local",quota_applicable=False,model_details={},detail="本機服務未連線")
        if self.port is None:
            return {**state, "detail": "Ollama 本機連接埠設定無效"}
        try:
            state.update(version=local_request("/api/version", port=self.port)["version"],installed=True)
            for row in local_request("/api/tags", port=self.port).get("models",[])[:96]:
                name=row["name"]
                if not name or ":cloud" in name or row.get("remote_model") or row.get("remote_host"):continue
                metadata=local_request("/api/show",{"model":name},port=self.port)
                caps=metadata.get("capabilities",[])
                if "completion" not in caps or metadata.get("remote_model") or metadata.get("remote_host"):continue
                state["models"].append(name)
                state["model_details"][name]={"efforts":[],"image":"vision" in caps,"context":None}
            state.update(ready=bool(state["models"]),detail="本機模型服務；僅使用已下載的對話模型")
        except (OSError,ValueError,KeyError,http.client.HTTPException):
            pass
        return state

    def run(self,prompt,cwd,cancel,timeout,on_line):
        state=self.probe()
        opt=ACTIVE.get() or {}
        result=dict(ok=False,text="",usage={},session=None,error=None,sources=[])
        if not state["ready"]:return {**result,"error":"unavailable","detail":state["detail"]}
        model=opt.get("model") or state["models"][0]
        validate_choice("ollama",state,{**opt,"model":model},bool(opt.get("image")))
        message={"role":"user","content":prompt}
        if opt.get("image"):message["images"]=[opt["image"]["image"]]
        connection=http.client.HTTPConnection("127.0.0.1",self.port,timeout=max(.1,timeout))
        done=threading.Event()
        deadline=time.monotonic()+timeout
        def watch():
            while not done.wait(.1):
                if cancel.is_set() or time.monotonic()>=deadline:
                    if sock:
                        try:sock.shutdown(socket.SHUT_RDWR)
                        except OSError:pass
                    break
        try:
            connection.connect()
            sock=connection.sock
            threading.Thread(target=watch,daemon=True).start()
            connection.request("POST","/api/chat",json.dumps({"model":model,"messages":[message],"stream":True,"think":False}),
                               {"Content-Type":"application/json"})
            reply=connection.getresponse()
            if reply.status!=200:return {**result,"error":"execution"}
            while time.monotonic()<deadline and not cancel.is_set():
                line=reply.readline(1000000)
                if not line:break
                event=json.loads(line)
                if event.get("error"):break
                if event.get("model"):result["model"]=event["model"]
                chunk=event.get("message",{}).get("content","")
                if chunk:
                    result["text"]=(result["text"]+chunk)[:60000]
                    if opt.get("stream"):opt["stream"](clean(result["text"]))
                if event.get("done"):
                    result.update(ok=True,usage={k:event[k] for k in ("prompt_eval_count","eval_count","total_duration") if k in event})
                    return result
        except (OSError,ValueError,http.client.HTTPException):
            pass
        finally:
            done.set()
            connection.close()
        return {**result,"error":"cancelled" if cancel.is_set() else "timeout" if time.monotonic()>=deadline else "execution"}


class DeepSeek:
    def probe(self):
        return dict(id="deepseek",installed=None,auth="api_not_authorized",ready=False,quota=None,models=[],
                    billing="api",detail="官方 API 依 token 計價；此專案未授權付費 API")
    def run(self,*args):
        return {"ok":False,"error":"permission","text":"","usage":{},"detail":"未開放 API 計費"}


def _chat_ollama_port():
    raw = os.getenv("EGG_OLLAMA_PORT", "11434")
    return int(raw) if re.fullmatch(r"[0-9]{1,5}", raw) else None


EXTRA={"ollama":LocalOllama(_chat_ollama_port()),"deepseek":DeepSeek()}
