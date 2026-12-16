"""R79 actual hosted dynamic cancellation, including queued and running work."""
import base64
import os
from unittest.mock import patch
import hashlib
import json
from pathlib import Path
import time
from rdte.r75.custody import owner_lease, proc_occurrence, write_json
from rdte.r76.service import Owner
from rdte.r76.test_service import Fixtures

class Routine(Fixtures):
    def cancel(self,name,auth=True):
        return self.call("PUT","/v1/tasks/"+name+"/cancel",auth=auth)
    def state(self,name,wanted):
        code,row=self.call("GET","/v1/tasks/"+name+"/status")
        return row if code==200 and row["state"]==wanted else False
    def progress(self,name):
        try:
            lines=(self.root/name/"foundry.jsonl").read_bytes().splitlines()[1:]
            return any(json.loads(base64.b64decode(json.loads(line)["event_b64"]))["event"]=="progress"
                       for line in lines)
        except (OSError,ValueError,KeyError):return False
    @patch.dict(os.environ, BTSE_FIXTURE_CANCEL_WINDOW="1")
    def test_running_and_queued_cancellation_then_next_work_and_restart(self):
        names=["job-0001","job-0002","job-0003","job-0004"]
        self.start()
        self.assertEqual(self.admit(names[0])[0],201)
        self.assertEqual(self.admit(names[1])[0],201)
        self.wait(lambda:self.state(names[0],"RUNNING") and self.state(names[1],"RUNNING"),timeout=20)
        self.assertEqual(self.admit(names[2])[0],201)
        self.assertTrue(self.state(names[2],"QUEUED"))
        self.assertEqual(self.cancel(names[2],auth=False)[0],401)
        self.assertEqual(self.cancel(names[2])[0],200)
        self.assertTrue(self.state(names[2],"CANCELLED"))
        self.assertTrue(self.cancel(names[2])[1]["idempotent"])
        self.assertFalse((self.root/names[2]/"worker-binding.json").exists())
        self.wait(lambda:self.progress(names[0]),timeout=30)
        binding=json.loads((self.root/names[0]/"worker-binding.json").read_text())
        code,receipt=self.cancel(names[0])
        self.assertEqual(code,202,receipt)
        self.assertEqual(receipt["state"],"RUNNING")
        intent=self.root/names[0]/"cancel-request.json"
        original=intent.read_bytes()
        code,duplicate=self.cancel(names[0])
        self.assertIn(code,(200,202))
        self.assertTrue(duplicate["idempotent"])
        self.assertEqual(original,intent.read_bytes())
        def retired():
            row=self.state(names[0],"CANCELLED")
            return row if row and row["history"]=="HISTORICAL_ONLY" else False
        cancelled=self.wait(retired)
        occ=proc_occurrence(binding["pid"])
        self.assertTrue(occ is None or occ["start_ticks"]!=binding["start_ticks"] or occ["state"]=="Z")
        self.assertEqual(cancelled["verified_bytes"],0)
        self.assertFalse(cancelled["retry_authorized"])
        self.wait(lambda:self.completed(names[1]))
        self.assertEqual(self.cancel(names[1])[0],409)
        self.assertEqual(self.admit(names[3])[0],201)
        self.wait(lambda:self.completed(names[3]))
        self.wait(lambda:self.call("GET","/healthz")[1]["active"]==0)
        journal=(self.root/names[0]/"foundry.jsonl").read_bytes()
        events=[json.loads(base64.b64decode(json.loads(line)["event_b64"])) for line in journal.splitlines()[1:]]
        self.assertEqual(sum(e["event"]=="cancel_requested" for e in events),1)
        self.assertEqual(sum(e["event"]=="retirement" for e in events),1)
        self.stop()
        self.start()
        states={}
        for name,wanted in zip(names,("CANCELLED","VERIFIED","CANCELLED","VERIFIED")):
            states[name]=self.wait(lambda n=name,w=wanted:self.state(n,w))
            self.assertEqual(self.admit(name)[0],200)
        self.assertEqual(journal,(self.root/names[0]/"foundry.jsonl").read_bytes())
        self.assertEqual(original,intent.read_bytes())
        self.assertEqual(self.call("GET","/healthz")[1]["active"],0)
        self.stop()
        self.retain(names)
        for name in names:
            for path in (self.root/name/"prelaunch.json",self.root/name/"state"/"tasks.json"):
                if name==names[2] and path.name=="prelaunch.json":
                    self.assertFalse(path.exists())
                    continue
                self.assertLessEqual(path.stat().st_size,1024*1024)
                (self.out/(name+"-"+path.name)).write_bytes(path.read_bytes())
        for name in (names[0],names[2]):
            (self.out/(name+"-cancel-request.json")).write_bytes((self.root/name/"cancel-request.json").read_bytes())
        (self.out/"cancel-routine.json").write_text(json.dumps({
            "classification":"HOSTED_DYNAMIC_CANCEL_NOT_NATIVE","source":self.source,
            "states":states,"actual_child_retired":True,"duplicate_intent_unchanged":True,
            "queued_never_dispatched":True,"cancelled_not_verified":True,
            "continued_dispatch":True,"restart_no_reexecution":True,
            "native_admission":False,"retry_authorized":False},sort_keys=True,indent=2)+"\n")

class Guards(Fixtures):
    def test_durable_queued_cancel_intent_replayed_without_worker(self):
        with owner_lease(self.root) as fd:
            o=Owner(self.root,self.foundry,self.control,self.source,fd)
            try:
                o.admission("job-0001")
                self.assertTrue(o.cancel_intent("job-0001"))
                original=(self.root/"job-0001"/"cancel-request.json").read_bytes()
                o.tick()
                self.assertEqual(o.task_status("job-0001")["state"],"CANCELLED")
                self.assertTrue(o.request_cancel("job-0001")["idempotent"])
                self.assertEqual(original,(self.root/"job-0001"/"cancel-request.json").read_bytes())
                self.assertFalse((self.root/"job-0001"/"worker-binding.json").exists())
            finally:o.close()
    def test_partial_dispatch_evidence_and_foreign_intent_refused(self):
        with owner_lease(self.root) as fd:
            o=Owner(self.root,self.foundry,self.control,self.source,fd)
            try:
                o.admission("job-0001")
                (self.root/"job-0001"/"foundry.jsonl").write_bytes(b"partial")
                with self.assertRaisesRegex(ValueError,"EXPLICIT_RECOVERY_REQUIRED"):
                    o.request_cancel("job-0001")
                o.admission("job-0002")
                write_json(self.root/"job-0002"/"cancel-request.json",
                    {"schema":"btse-r79-cancel-intent/v1","task":"job-0002","source":"a"*40})
                for i,name in enumerate(("prelaunch.json","worker-binding.pending","recovery.pending"),3):
                    task=f"job-{i:04d}"
                    o.admission(task)
                    (self.root/task/name).write_bytes(b"partial")
                    with self.assertRaisesRegex(ValueError,"EXPLICIT_RECOVERY_REQUIRED"):
                        o.request_cancel(task)
                o.tick()
                self.assertEqual(o.health()["active"],0)
                self.assertEqual(o.health()["reconciliation_required"],[f"job-{i:04d}" for i in range(1,6)])
                self.assertEqual(o.task_status("job-0002")["state"],"QUEUED")
            finally:o.close()
