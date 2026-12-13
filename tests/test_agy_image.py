# SPDX-License-Identifier: Apache-2.0
import asyncio
import hashlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from egg.agy_image import credit_policy_allows, image_turn, skill_turn
from egg.discussion import catalog
from egg import providers

MODEL="gemini-3.8-flash-low"
PEER="""
import json,sys,time,os
from pathlib import Path
case=sys.argv[1]
def emit(event):print(json.dumps({"jsonrpc":"2.0",**event}),flush=True)
assert json.loads(sys.argv[sys.argv.index("--settings")+1])["useG1Credits"] is False
assert "--sandbox" in sys.argv and "--include-default-customizations=false" in sys.argv
for line in sys.stdin:
 e=json.loads(line)
 if "method" not in e:
  if case=="skill-client":
   assert e["id"]==91 and e["result"]["content"]=="test skill"
   emit({"method":"session/update","params":{"sessionId":"s","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"GREEN"}}}})
   emit({"id":active,"result":{"stopReason":"end_turn","usage":{"inputTokens":18,"outputTokens":3}}})
  continue
 m=e["method"];p=e["params"]
 if m=="initialize":r={"protocolVersion":1,"agentCapabilities":{"promptCapabilities":{"image":case!="noimage"}}}
 elif m=="session/new":r={"sessionId":"s","models":{"availableModels":[{"modelId":"gemini-3.8-flash-low"}]}}
 elif m=="session/set_config_option":
  assert p["configId"]=="mode" and p["value"]=="plan"
  r={"configOptions":[{"id":"mode","currentValue":"plan"},{"id":"model","currentValue":"gemini-3.8-flash"},{"id":"thought_level","currentValue":"high" if case=="wrong_model" else "low"}]}
 elif m=="session/set_model":assert p["modelId"]=="gemini-3.8-flash-low";r={}
 elif m=="session/prompt":
  if case.startswith("skill-"):
   assert p["prompt"]==[{"type":"text","text":"read"}]
   def tool(event,**fields):emit({"method":"session/update","params":{"sessionId":"s","update":{"sessionUpdate":event,**fields}}})
   if case=="skill-client":
    active=e["id"]
    emit({"id":91,"method":"fs/read_text_file","params":{"sessionId":"s","path":"SKILL.md"}})
    continue
   tool("tool_call",toolCallId="read-1",kind="read" if case!="skill-shell" else "execute",status="in_progress",
        locations=[{"path":"other.md" if case=="skill-other" else "SKILL.md"}])
   suffix="other.md" if case=="skill-alias-other" else "SKILL.md"
   alias=("/" if os.name=="nt" else "")+(Path.cwd()/suffix).as_posix()
   tool("tool_call_update",toolCallId="read-2" if case=="skill-forged-update" else "read-1",status="completed",
        locations=[{"path":alias}])
  else:
   assert p["prompt"]==[{"type":"image","mimeType":"image/png","data":"AA=="},{"type":"text","text":"read"}]
  def msg(s,kind):emit({"method":"session/update","params":{"sessionId":s,"update":{"sessionUpdate":kind,"content":{"type":"text","text":"GREEN"}}}})
  msg("other","agent_message_chunk");msg("s","agent_message_chunk")
  if case=="tool":emit({"id":33,"method":"session/request_permission","params":{}});continue
  if case=="crash":sys.exit(0)
  if case=="hang":time.sleep(10)
  r={"stopReason":"end_turn","usage":{"outputTokens":3}}
 emit({"id":e["id"],"result":r})
"""

class AgYImageTests(unittest.TestCase):
    def run_skill(self,case):
        body=b"test skill"
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            skill=root/"SKILL.md"
            skill.write_bytes(body)
            return asyncio.run(skill_turn([sys.executable,"-u","-c",PEER,case],root,os.environ,
                providers.google_settings(),MODEL,"read",threading.Event(),time.monotonic()+8,skill,body))

    def test_skill_records_targeted_tool_and_client_reads_separately(self):
        native=self.run_skill("skill-approved")
        self.assertTrue(native["ok"])
        self.assertEqual(native["observedSkillReads"],[{"item":"read-1","path":"SKILL.md"}])
        self.assertEqual(native["reads"],[])
        client=self.run_skill("skill-client")
        self.assertTrue(client["ok"])
        self.assertEqual(client["reads"],[{"path":"SKILL.md","contentSha256":hashlib.sha256(b"test skill").hexdigest()}])

    def test_skill_rejects_other_targets_tools_and_uncorrelated_completion(self):
        for case in ("skill-other","skill-shell","skill-forged-update","skill-alias-other"):
            with self.subTest(case=case):
                result=self.run_skill(case)
                self.assertEqual((result["ok"],result["error"],result["text"]),(False,"permission",""))

    def run_peer(self,case,cancel=None,timeout=8):
        updates=[]
        with tempfile.TemporaryDirectory() as cwd:
            result=asyncio.run(image_turn([sys.executable,"-u","-c",PEER,case],cwd,os.environ,
                providers.google_settings(),{"model":MODEL,"image":{"suffix":".png","image":"AA=="},"stream":updates.append},
                "read",cancel or threading.Event(),time.monotonic()+timeout))
        return result,updates

    def test_stream_and_verified_terminal(self):
        r,updates=self.run_peer("success")
        self.assertTrue(r["ok"])
        self.assertEqual(r["acpSession"],{"id":"s","model":"gemini-3.8-flash","effort":"low"})
        self.assertEqual(updates,["GREEN"])
        self.assertEqual((r["model"],r["session"],r["text"],r["usage"]),(None,"s","GREEN",{"outputTokens":3}))

    def test_failure_never_counts_partial_answer(self):
        for scenario,reason in [("tool","permission"),("crash","crash"),("noimage","unavailable"),("wrong_model","unavailable")]:
            with self.subTest(case=scenario):
                result,_=self.run_peer(scenario)
                self.assertEqual((result["ok"],result["error"],result["text"]),(False,reason,""))

    def test_bounded_stop(self):
        event=threading.Event()
        timer=threading.Timer(.25,event.set)
        timer.start()
        try:
            self.assertEqual(self.run_peer("hang",event)[0]["error"],"cancelled")
        finally:
            timer.join()
        self.assertEqual(self.run_peer("hang",timeout=.3)[0]["error"],"timeout")

    def test_version_and_model_scoped(self):
        def models(version):return catalog({"id":"antigravity","version":version,"models":[MODEL,"another"]})
        self.assertTrue(models("1.5.16")[MODEL]["image"])
        self.assertFalse(models("1.5.16")["another"]["image"])
        self.assertFalse(models("changed")[MODEL]["image"])

    def test_credit_policy(self):
        with tempfile.TemporaryDirectory() as folder:
            file=Path(folder)/"settings.json"
            self.assertTrue(credit_policy_allows(file))
            for content,allowed in [('{}',True),('{"useG1Credits":false}',True),('{"useG1Credits":true}',False),
                                    ('{"modelProvider":"custom"}',False),('[]',False),('{',False)]:
                file.write_text(content)
                self.assertEqual(credit_policy_allows(file),allowed)

    def test_provider_guards_before_image_dispatch(self):
        state={"id":"antigravity","version":"1.5.16","models":[MODEL],"ready":True,"quota":79,
               "auth":"official_oauth","quota_source":"official"}
        options={"model":MODEL,"image":{"image":"AA==","suffix":".png"},"reserve":20,"stream":lambda _:None}
        token=providers.discussion.ACTIVE.set(options)
        try:
            for method,allowed,quota,error in [("custom",True,79,"permission"),("oauth-personal",False,79,"permission"),
                                              ("oauth-personal",True,None,"quota"),("oauth-personal",True,20,"quota")]:
                with self.subTest(method=method,allowed=allowed,quota=quota), \
                     patch.object(providers,"probe",return_value={**state,"quota":quota}), \
                     patch.object(providers,"google_auth_type",return_value=method), \
                     patch("egg.agy_image.credit_policy_allows",return_value=allowed), \
                     patch("egg.agy_image.image_turn") as turn:
                    r=providers.run("antigravity","image",".",threading.Event(),5,lambda _:None)
                    self.assertEqual(r["error"],error)
                    turn.assert_not_called()
        finally:
            providers.discussion.ACTIVE.reset(token)
