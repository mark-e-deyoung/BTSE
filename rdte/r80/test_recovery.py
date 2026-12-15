"""Generated loopback only. Process exits occur solely inside test subprocesses."""
import json
import subprocess
import time
from rdte.r75.test_service import Fixtures, Routine, OwnerDeath as Death

def crash(case, op, task, marker):
    cmd=case.cmd(op,task)
    code="""
import sys, os, threading, linecache
from rdte.r75 import service
marker=sys.argv.pop(1)
def trace(frame,event,arg):
    if event=="line" and frame.f_code.co_name in ("run_task","recover"):
        if linecache.getline(frame.f_code.co_filename,frame.f_lineno).strip().startswith(marker):
            os._exit(87)
    return trace
threading.settrace(trace)
sys.settrace(trace)
sys.exit(service.main())
"""
    p=subprocess.run([cmd[0],"-c",code,marker,*cmd[3:]],capture_output=True,timeout=45)
    case.assertEqual(p.returncode,87,p.stderr)

class Crash(Fixtures):
    def test_consumed_claim_without_binding(self):
        for task,marker in [("complete-a","claimed=True"),("complete-b","record_worker(")]:
            with self.subTest(boundary=marker):
                self.call("admit",task)
                crash(self,"dispatch",task,marker)
                self.assertFalse((self.root/task/"worker-binding.json").exists())
                deadline=time.monotonic()+15
                while self.call("recover",task,success=False)=="CONTROLLER_LEASE_BUSY":
                    self.assertLess(time.monotonic(),deadline,"inherited lease did not retire")
                    time.sleep(.1)
                self.assertFalse((self.root/task/"worker-binding.json").exists())
                self.assertEqual(self.call("status",task)["state"],"RUNNING")
                self.assertEqual(self.call("dispatch",task,success=False),"TASK_NOT_QUEUED")
                self.assertFalse((self.root/task/"recovery.json").exists())
                self.retain(task)

class OwnerDeath(Death):
    def call(self,op,task=None,**kw):
        if op!="recover" or kw.get("success") is False:
            return super().call(op,task,**kw)
        super().call(op,task,source="a"*40,success=False)
        result=super().call(op,task)
        p=self.root/task/"recovery.json"
        data=p.read_bytes()
        inode=p.stat().st_ino
        self.assertEqual(super().call(op,task),result)
        self.assertEqual((p.read_bytes(),p.stat().st_ino),(data,inode))
        p.write_text(json.dumps(dict(result,retry_authorized=True)))
        try:
            self.assertEqual(super().call(op,task,success=False),"UNKNOWN_RECEIPT_DRIFT")
        finally:
            p.write_bytes(data)
        return result

class ReceiptGap(Death):
    def call(self,op,task=None,**kw):
        if op!="recover" or kw.get("success") is False:
            return super().call(op,task,**kw)
        crash(self,op,task,"write_json(receipt,out)")
        self.assertEqual(super().call(op,task,success=False),"UNKNOWN_RECEIPT_MISSING")
        self.assertFalse((self.root/task/"recovery.json").exists())
        self.assertEqual(super().call("status",task)["state"],"UNKNOWN")
        self.assertEqual(super().call("drain")["dispatched"],0)
        raise GapChecked()

    def test_surviving_child_lease_blocks_replacement_then_unknown(self):
        with self.assertRaises(GapChecked):
            super().test_surviving_child_lease_blocks_replacement_then_unknown()

class GapChecked(Exception):
    pass
