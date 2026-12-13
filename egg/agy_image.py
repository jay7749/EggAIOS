# SPDX-License-Identifier: Apache-2.0
"""Tool-restricted Antigravity ACP image and Skill turns."""
import asyncio
import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path

from . import discussion


class AcpFailure(Exception):
    def __init__(self, category, detail):
        super().__init__(detail)
        self.category = category


def credit_policy_allows(settings_file):
    try:
        settings = json.loads(settings_file.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return True  # The documented default for useG1Credits is off.
    except (OSError, ValueError):
        return False
    return isinstance(settings, dict) and settings.get("useG1Credits", False) is False and not settings.get("modelProvider")


async def image_turn(cmd, cwd, env, settings, options, prompt, cancel, deadline):
    image = options["image"]
    mime = "image/png" if image["suffix"] == ".png" else "image/jpeg"
    blocks = [{"type":"image","mimeType":mime,"data":image["image"]},{"type":"text","text":prompt}]
    return await _restricted_turn(cmd,cwd,env,settings,options["model"],blocks,options["stream"],cancel,deadline)


async def skill_turn(cmd, cwd, env, settings, model, prompt, cancel, deadline, skill, body):
    workspace = Path(cwd).resolve()
    if skill is not None:
        skill = skill.resolve(strict=True)
        if not skill.is_relative_to(workspace) or skill.name != "SKILL.md" or skill.read_bytes() != body:
            raise ValueError("隔離試驗的 Skill 檔案未通過核對")
    return await _restricted_turn(cmd,cwd,env,settings,model,[{"type":"text","text":prompt}],
                                  lambda _:None,cancel,deadline,skill=skill,body=body)


async def _restricted_turn(cmd, cwd, env, settings, model, blocks, stream, cancel, deadline, *, skill=None, body=None):
    from .providers import _base, _classify
    result = _base()
    process = await asyncio.create_subprocess_exec(
        *cmd, "--settings", settings, "acp", "--sandbox", "--include-default-customizations=false",
        cwd=cwd, env=env, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=subprocess.DEVNULL, limit=2_000_000, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    sequence = 0
    workspace = Path(cwd).resolve()
    relative = skill.relative_to(workspace).as_posix() if skill is not None else None
    tool_reads = {}
    fetched = []

    def matches(path):
        if skill is None or not isinstance(path,str) or not path:
            return False
        if os.name == "nt" and re.match(r"^/[a-zA-Z]:/",path):
            path=path[1:]
        return (workspace/Path(path)).resolve()==skill

    async def send(record):
        process.stdin.write((json.dumps({"jsonrpc":"2.0", **record}) + "\n").encode())
        await process.stdin.drain()

    async def call(method, params):
        nonlocal sequence
        sequence += 1
        await send({"id":sequence, "method":method, "params":params})
        while True:
            line = await process.stdout.readline()
            if not line:
                raise AcpFailure("crash", "ACP 在終止回執前關閉")
            event = json.loads(line)
            if "method" in event and "id" in event:
                if event["method"] == "fs/read_text_file" and skill is not None:
                    request = event.get("params") or {}
                    if (result["session"] and request.get("sessionId")==result["session"] and matches(request.get("path"))
                            and request.get("line") is None and request.get("limit") is None):
                        await send({"id":event["id"],"result":{"content":body.decode("utf8")}})
                        fetched.append({"path":relative,"contentSha256":hashlib.sha256(body).hexdigest()})
                        continue
                if event["method"] == "session/request_permission":
                    await send({"id":event["id"], "result":{"outcome":{"outcome":"cancelled"}}})
                else:
                    await send({"id":event["id"], "error":{"code":-32601,"message":"Client capability unavailable"}})
                raise AcpFailure("permission", "ACP 要求未授權的工具，已停止")
            if event.get("method") == "session/update":
                params = event.get("params") or {}
                if not result["session"] or params.get("sessionId") != result["session"]:
                    continue
                update = params.get("update") or {}
                if update.get("sessionUpdate") in ("tool_call","tool_call_update"):
                    call_id = update.get("toolCallId")
                    locations = update.get("locations") or []
                    exact = (isinstance(locations,list) and bool(locations) and
                             all(isinstance(loc,dict) and matches(loc.get("path")) for loc in locations))
                    if not isinstance(call_id,str) or not re.fullmatch(r"[\w.-]{1,200}",call_id):
                        raise AcpFailure("permission", "ACP 工具回執無法驗證")
                    if update["sessionUpdate"] == "tool_call":
                        if update.get("kind") != "read" or not exact or call_id in tool_reads:
                            raise AcpFailure("permission", "ACP 使用未授權的工具或檔案，已停止")
                        tool_reads[call_id] = False
                    elif call_id not in tool_reads or (locations and not exact) or update.get("kind") not in (None,"read"):
                        raise AcpFailure("permission", "ACP 工具更新與授權檔案不符")
                    if update.get("status") == "completed":
                        tool_reads[call_id] = True
                if update.get("sessionUpdate") == "agent_message_chunk":
                    block = update.get("content") or {}
                    if block.get("type") == "text" and isinstance(block.get("text"), str):
                        result["text"] += block["text"]
                        if len(result["text"]) > 60000:
                            raise AcpFailure("execution", "ACP 回答超過長度限制")
                        stream(discussion.clean(result["text"]))
            elif event.get("id") == sequence:
                if "error" in event:
                    message = str(event["error"].get("message",""))
                    raise AcpFailure(_classify(message), "ACP 要求失敗：" + method)
                if not isinstance(event.get("result"),dict):
                    raise AcpFailure("execution","ACP 未回傳有效結果")
                return event["result"]

    async def run():
        capabilities = {"fs":{"readTextFile":True,"writeTextFile":False}} if skill is not None else {}
        init = await call("initialize", {"protocolVersion":1, "clientCapabilities":capabilities,
            "clientInfo":{"name":"EggAIOS","version":"0.1"}})
        if init.get("protocolVersion") != 1:
            raise AcpFailure("unavailable","ACP 協定版本未通過驗證")
        if blocks[0]["type"] == "image" and init.get("agentCapabilities",{}).get("promptCapabilities",{}).get("image") is not True:
            raise AcpFailure("unavailable","官方 ACP 未回報圖片輸入能力")
        session = await call("session/new", {"cwd":str(Path(cwd).resolve()),"mcpServers":[]})
        sid = session.get("sessionId")
        if not isinstance(sid,str) or not sid:
            raise AcpFailure("execution","ACP 未回傳 Session ID")
        result["session"] = sid
        choices = session.get("models") or {}
        if model not in {m.get("modelId") for m in choices.get("availableModels",[])}:
            raise AcpFailure("unavailable","指定模型未列於 ACP Session")
        if choices.get("currentModelId") != model:
            await call("session/set_model", {"sessionId":sid,"modelId":model})
        configured = await call("session/set_config_option", {"sessionId":sid,"configId":"mode","value":"plan"})
        values = {c["id"]:c.get("currentValue") for c in configured.get("configOptions",[])
                  if c.get("id") in {"mode","model","thought_level"}}
        if values.get("mode") != "plan":
            raise AcpFailure("permission","ACP 未確認規劃模式")
        if model != values.get("model") and model != f"{values.get('model')}-{values.get('thought_level')}":
            raise AcpFailure("unavailable","ACP 會話設定與指定模型不符")
        result["acpSession"] = {"model":values.get("model"),"effort":values.get("thought_level"),
            "id":sid if re.fullmatch(r"[a-zA-Z0-9_-]{1,128}",sid) else None}
        terminal = await call("session/prompt", {"sessionId":sid,"prompt":blocks})
        if terminal.get("stopReason") != "end_turn" or not result["text"].strip():
            raise AcpFailure("execution","ACP 缺少完整回答")
        usage = terminal.get("usage") or {}
        result["usage"] = {k:v for k,v in usage.items() if type(v) is int and v >= 0}
        result["text"] = discussion.clean(result["text"])
        if relative is not None:
            result["reads"] = fetched
            result["observedSkillReads"] = [{"item":call_id,"path":relative} for call_id,complete in tool_reads.items() if complete]
        result["ok"] = True

    task = asyncio.create_task(run())
    try:
        while True:
            if cancel.is_set() or time.monotonic() >= deadline:
                raise AcpFailure("cancelled" if cancel.is_set() else "timeout","圖片辨識已停止")
            if (await asyncio.wait({task}, timeout=.1))[0]:
                await task
                break
    except AcpFailure as exc:
        result.update(ok=False,error=exc.category,detail=str(exc),text="")
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        result.update(ok=False,error="execution",detail="無法讀取官方 ACP 回執",text="")
    finally:
        task.cancel()
        await asyncio.gather(task,return_exceptions=True)
        if not result["ok"] and process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        process.stdin.close()
        try:
            await asyncio.wait_for(process.wait(),2)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()
    return result
