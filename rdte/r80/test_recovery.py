"""Generated loopback only. Process exits occur solely inside test subprocesses."""
import hashlib
import json
import subprocess
import time
from rdte.r75.test_service import Fixtures, Routine as Baseline, OwnerDeath as Death

def crash(case, op, task, marker):
    cmd=case.cmd(op,task)
    code="""
import sys, os, threading, linecache
from rdte.r75 import service
marker=sys.argv.pop(1)
def trace(frame,event,arg):
    if event=="line" and frame.f_code.co_name in ("run_task","record_worker","recover"):
        if linecache.getline(frame.f_code.co_filename,frame.f_lineno).strip().startswith(marker):
            os._exit(87)
    return trace
threading.settrace(trace)
sys.settrace(trace)
sys.exit(service.main())
"""
    p=subprocess.run([cmd[0],"-c",code,marker,*cmd[3:]],capture_output=True,timeout=45)
    case.assertEqual(p.returncode,87,p.stderr)

class Evidence:
    def retain(self,task):
        super().retain(task)
        own=self.root/task
        for name in ("prelaunch.json","worker-binding.pending","recovery.pending","state/tasks.json"):
            path=own/name
            if path.is_file() and path.stat().st_size<=1024*1024:
                (self.out/(task+"-"+path.name)).write_bytes(path.read_bytes())

    def held(self,task,state):
        own=self.root/task
        journal=own/"state"/"tasks.json"
        original=journal.read_bytes()
        row=self.call("status",task)
        self.assertEqual((row["state"],row["attempt"],row["verified_bytes"],row["digest"]),
                         (state,1,0,""))
        self.assertEqual(row["history"],"UNRECONCILED_OR_NOT_STARTED")
        self.assertFalse(row["native_admission"] or row["retry_authorized"])
        self.assertEqual(self.call("dispatch",task,success=False),"TASK_NOT_QUEUED")
        self.assertEqual(self.call("drain")["dispatched"],0)
        self.assertEqual(journal.read_bytes(),original)

    def after_lease(self,task,success):
        deadline=time.monotonic()+15
        while True:
            p=subprocess.run(self.cmd("recover",task),capture_output=True,text=True,timeout=45)
            if p.returncode==2 and p.stderr.strip()=="CONTROLLER_LEASE_BUSY":
                self.assertLess(time.monotonic(),deadline,"inherited lease did not retire")
                time.sleep(.1)
                continue
            self.assertEqual(p.returncode,0 if success else 2,p.stderr)
            if success:
                return json.loads(p.stdout)
            self.assertFalse(p.stdout)
            return p.stderr.strip()

class Routine(Evidence,Baseline):
    pass

class Crash(Evidence,Fixtures):
    def test_consumed_claim_without_binding(self):
        for task,marker,reason in (
            ("complete-a","claimed=True","PRELAUNCH_MISSING"),
            ("interrupted","proc=subprocess.Popen(","WORKER_BINDING_MISSING"),
            ("complete-b","record_worker(","WORKER_BINDING_MISSING")):
            with self.subTest(boundary=marker):
                self.call("admit",task)
                own=self.root/task
                try:
                    crash(self,"dispatch",task,marker)
                    before=(own/"state"/"tasks.json").read_bytes()
                    self.assertEqual(self.after_lease(task,False),reason)
                    self.assertEqual(self.call("recover",task,success=False),reason)
                    self.assertEqual((own/"prelaunch.json").exists(),reason!="PRELAUNCH_MISSING")
                    for name in ("worker-binding.json","worker-binding.pending","recovery.json","recovery.pending"):
                        self.assertFalse((own/name).exists())
                    self.held(task,"RUNNING")
                    self.assertEqual((own/"state"/"tasks.json").read_bytes(),before)
                finally:
                    self.retain(task)

class Binding(Evidence,Fixtures):
    def test_before_and_after_binding_publication(self):
        for task,marker in (("complete-a",'publish(own,"worker-binding")'),
                            ("complete-b","child=collect_child(")):
            with self.subTest(boundary=marker):
                self.call("admit",task)
                own=self.root/task
                try:
                    crash(self,"dispatch",task,marker)
                    path=own/("worker-binding.pending" if task=="complete-a" else "worker-binding.json")
                    binding=path.read_bytes()
                    history=(own/"foundry.jsonl").read_bytes()
                    if task=="complete-a":
                        conflict=own/"recovery.pending"
                        conflict.write_bytes(b"partial")
                        try:
                            self.assertEqual(self.after_lease(task,False),"PUBLICATION_CONFLICT")
                            self.assertEqual(path.read_bytes(),binding)
                            self.assertFalse((own/"worker-binding.json").exists())
                        finally:
                            conflict.unlink()
                    result=self.after_lease(task,True)
                    self.assertEqual(result["binding_sha256"],hashlib.sha256(binding).hexdigest())
                    self.assertEqual((own/"worker-binding.json").read_bytes(),binding)
                    self.assertFalse((own/"worker-binding.pending").exists())
                    self.assertEqual(self.call("recover",task),result)
                    self.held(task,"UNKNOWN")
                    self.assertEqual((own/"foundry.jsonl").read_bytes(),history)
                finally:
                    self.retain(task)

class OwnerDeath(Evidence,Death):
    def call(self,op,task=None,**kw):
        if op!="recover" or kw.get("success") is False:
            return super().call(op,task,**kw)
        own=self.root/task
        foreign="a"*40 if self.source!="a"*40 else "b"*40
        wrong_source=lambda: super(OwnerDeath,self).call(op,task,source=foreign,success=False)
        self.assertEqual(wrong_source(),"ENROLLMENT_RECONCILIATION_REQUIRED")
        self.held(task,"RUNNING")
        crash(self,op,task,'rec=go(root,task,control,"recover-exclusive")')
        intent=(own/"recovery.pending").read_bytes()
        self.assertFalse((own/"recovery.json").exists())
        self.held(task,"RUNNING")
        result=super().call(op,task)
        p=own/"recovery.json"
        binding=own/"worker-binding.json"
        data=p.read_bytes()
        original=binding.read_bytes()
        self.assertEqual(data,intent)
        self.assertEqual(result["source"],self.source)
        self.assertEqual(result["binding_sha256"],hashlib.sha256(original).hexdigest())
        inode=p.stat().st_ino
        state=(own/"state"/"tasks.json").read_bytes()
        self.assertEqual(wrong_source(),"ENROLLMENT_RECONCILIATION_REQUIRED")
        self.assertEqual(super().call(op,task),result)
        self.assertEqual((p.read_bytes(),p.stat().st_ino),(data,inode))
        b=json.loads(original)
        try:
            binding.write_text(json.dumps(dict(b,parent_pid=None)))
            self.assertEqual(super().call(op,task,success=False),"WORKER_BINDING_REFUSED")
            binding.write_text(json.dumps(dict(b,start_ticks=b["start_ticks"]+1)))
            self.assertEqual(super().call(op,task,success=False),"UNKNOWN_RECEIPT_DRIFT")
        finally:
            binding.write_bytes(original)
        try:
            p.write_text(json.dumps(dict(result,retry_authorized=True)))
            self.assertEqual(super().call(op,task,success=False),"UNKNOWN_RECEIPT_DRIFT")
        finally:
            p.write_bytes(data)
        self.held(task,"UNKNOWN")
        self.assertEqual((own/"state"/"tasks.json").read_bytes(),state)
        return result

class ReceiptGap(Evidence,Death):
    def call(self,op,task=None,**kw):
        if op!="recover" or kw.get("success") is False:
            return super().call(op,task,**kw)
        own=self.root/task
        crash(self,op,task,'publish(own,"recovery")')
        pending=own/"recovery.pending"
        receipt=own/"recovery.json"
        journal=own/"state"/"tasks.json"
        before=journal.read_bytes()
        intent=pending.read_bytes()
        self.assertFalse(receipt.exists())
        self.held(task,"UNKNOWN")
        # No guessing when both receipt and durable intent are absent.
        hidden=own/"held.pending"
        pending.rename(hidden)
        try:
            self.assertEqual(super().call(op,task,success=False),"UNKNOWN_RECEIPT_MISSING")
            self.assertFalse(receipt.exists())
        finally:
            hidden.rename(pending)
        try:
            pending.write_text(json.dumps(dict(json.loads(intent),binding_sha256="0"*64)))
            self.assertEqual(super().call(op,task,success=False),"UNKNOWN_RECEIPT_DRIFT")
            self.assertFalse(receipt.exists())
        finally:
            pending.write_bytes(intent)
        result=super().call(op,task)
        self.assertEqual(receipt.read_bytes(),intent)
        self.assertFalse(pending.exists())
        self.assertEqual(super().call(op,task),result)
        self.held(task,"UNKNOWN")
        self.assertEqual(journal.read_bytes(),before)
        return result
