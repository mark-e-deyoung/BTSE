"""R75 independent actual hosted routine and controller-death qualification."""
import base64
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from rdte.r75.custody import proc_occurrence

class Fixtures(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="btse-r75-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.source=os.environ["BTSE_R75_SOURCE"]
        self.control=os.environ["BTSE_R75_CONTROL"]
        self.foundry=os.environ["BTSE_R75_FOUNDRY"]
        self.out=Path(os.environ["BTSE_R75_EVIDENCE_DIR"])

    def cmd(self,op,task=None,source=None,heartbeat=1):
        a=[sys.executable,"-m","rdte.r75.service",op,"--root",str(self.root),
           "--control",self.control,"--foundry",self.foundry,"--source",source or self.source,
           "--heartbeat",str(heartbeat)]
        if task:a += ["--task",task]
        return a

    def call(self,op,task=None,*,success=True,source=None):
        p=subprocess.run(self.cmd(op,task,source),capture_output=True,text=True,timeout=45)
        if success:
            self.assertEqual(p.returncode,0,p.stderr)
            return json.loads(p.stdout)
        self.assertEqual(p.returncode,2,(p.returncode,p.stdout,p.stderr))
        self.assertEqual(p.stdout,"")
        return p.stderr.strip()

    def retain(self,task):
        own=self.root/task
        for n in ("manifest.json","admission-receipt.json","enrollment.json",
                  "foundry.jsonl","anchor.json","worker-binding.json","recovery.json"):
            p=own/n
            if p.is_file() and p.stat().st_size<=1024*1024:
                (self.out/(task+"-"+n)).write_bytes(p.read_bytes())

class Routine(Fixtures):
    def test_explicit_admission_dispatch_status_across_processes(self):
        try:
            a=self.call("admit","complete-a")
            b=self.call("admit","complete-b")
            self.assertEqual(a["state"],"QUEUED")
            self.assertEqual(b["state"],"QUEUED")
            self.assertFalse(a["idempotent"])
            path=self.root/"complete-a"/"state"/"tasks.json"
            original=path.read_bytes()
            again=self.call("admit","complete-a")
            self.assertTrue(again["idempotent"])
            self.assertEqual(again["state"],"QUEUED")
            self.assertEqual(original,path.read_bytes())
            self.assertEqual(self.call("status","complete-a")["state"],"QUEUED")
            self.assertFalse((self.root/"complete-a"/"foundry.jsonl").exists())
            self.assertEqual(self.call("admit","complete-a",success=False,source="e"*40),
                             "ENROLLMENT_RECONCILIATION_REQUIRED")
            self.assertEqual(original,path.read_bytes())
            dispatched=self.call("drain")
            self.assertEqual(dispatched["dispatched"],2)
            self.assertTrue(all(x["prior_enrollment_consumed"] and x["child_retired"]
                                for x in dispatched["tasks"]))
            states={}
            for name in ("complete-a","complete-b"):
                s=self.call("status",name)
                self.assertEqual(s["state"],"VERIFIED")
                self.assertEqual(s["verified_bytes"],2107384)
                self.assertEqual(s["digest"],"96cbb5fd8b5f41ef241030923772c963b356c37e16cee41dc01f3de891d15caf")
                self.assertEqual(s["history"],"HISTORICAL_ONLY")
                self.assertEqual(self.call("admit",name)["state"],"VERIFIED")
                self.assertEqual(self.call("dispatch",name,success=False),"TASK_NOT_QUEUED")
                states[name]=s
            self.assertEqual(self.call("drain")["dispatched"],0)
            report={"classification":"HOSTED_DURABLE_ADMISSION_DISPATCH_NOT_NATIVE",
                    "source":self.source,"states":states,"duplicate_admission_no_mutation":True,
                    "source_drift_refused":True,"separate_processes":True,
                    "second_drain_no_reexecution":True,"native_admission":False}
            (self.out/"routine.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        finally:
            for task in ("complete-a","complete-b"):self.retain(task)

class OwnerDeath(Fixtures):
    def test_surviving_child_lease_blocks_replacement_then_unknown(self):
        task="interrupted"
        self.call("admit",task)
        parent=subprocess.Popen(self.cmd("dispatch",task,heartbeat=5),
                                stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        pidfd=None
        own=self.root/task
        try:
            deadline=time.monotonic()+12
            binding=None
            while time.monotonic()<deadline:
                if parent.poll() is not None:
                    _,err=parent.communicate(timeout=2)
                    self.fail("controller exited before worker witness: "+err)
                try:
                    b=json.loads((own/"worker-binding.json").read_text())
                    rows=(own/"foundry.jsonl").read_bytes().splitlines()[1:]
                    events=[json.loads(base64.b64decode(json.loads(line)["event_b64"]))
                            for line in rows]
                    if any(e["event"]=="worker_heartbeat" for e in events):
                        binding=b;break
                except (FileNotFoundError,ValueError,KeyError):pass
                time.sleep(.025)
            self.assertIsNotNone(binding,"actual child heartbeat and binding missing")
            pid=binding["pid"]
            occ=proc_occurrence(pid)
            self.assertIsNotNone(occ)
            self.assertEqual(occ["parent"],parent.pid)
            self.assertEqual(occ["start_ticks"],binding["start_ticks"])
            pidfd=os.pidfd_open(pid)
            # Stop the exact owned child occurrence while it holds the inherited lease.
            signal.pidfd_send_signal(pidfd,signal.SIGSTOP)
            deadline=time.monotonic()+2
            while time.monotonic()<deadline and proc_occurrence(pid)["state"]!="T":
                time.sleep(.02)
            self.assertEqual(proc_occurrence(pid)["state"],"T")
            parent.kill()
            parent.communicate(timeout=5)
            self.assertEqual(parent.returncode,-9)
            self.assertFalse(select.select([pidfd],[],[],0)[0],"child already retired")
            self.assertEqual(self.call("status",task)["state"],"RUNNING")
            self.assertEqual(self.call("recover",task,success=False),"CONTROLLER_LEASE_BUSY")
            self.assertEqual(self.call("status",task)["state"],"RUNNING")
            # No signal to an unbound PID. Resume and wait on the original pidfd.
            signal.pidfd_send_signal(pidfd,signal.SIGCONT)
            self.assertTrue(select.select([pidfd],[],[],10)[0],"owned child did not retire")
            history=(own/"foundry.jsonl").read_bytes()
            self.assertFalse((own/"anchor.json").exists())
            recovery=self.call("recover",task)
            self.assertEqual(recovery["state"],"UNKNOWN")
            self.assertTrue(recovery["lease_reacquired"] and recovery["prior_child_retired"])
            self.assertEqual(history,(own/"foundry.jsonl").read_bytes())
            status=self.call("status",task)
            self.assertEqual(status["state"],"UNKNOWN")
            self.assertEqual(status["history"],"UNRECONCILED_OR_NOT_STARTED")
            self.assertFalse(status["retry_authorized"])
            self.assertEqual(self.call("dispatch",task,success=False),"TASK_NOT_QUEUED")
            self.assertEqual(self.call("drain")["dispatched"],0)
            report={"classification":"HOSTED_ACTUAL_OWNER_DEATH_LEASE_UNKNOWN_NOT_NATIVE",
                    "source":self.source,"controller_sigkill":True,
                    "surviving_child_stopped":True,"replacement_refused":True,
                    "owned_child_pidfd_retired":True,"state":status["state"],
                    "attempt":status["attempt"],"original_unanchored_journal_preserved":True,
                    "original_journal_sha256":hashlib.sha256(history).hexdigest(),
                    "automatic_retry":False,"native_admission":False}
            (self.out/"owner-death.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        finally:
            if parent.poll() is None:parent.kill();parent.communicate(timeout=5)
            if pidfd is not None:
                if not select.select([pidfd],[],[],0)[0]:
                    try:signal.pidfd_send_signal(pidfd,signal.SIGKILL)
                    except ProcessLookupError:pass
                    select.select([pidfd],[],[],5)
                os.close(pidfd)
            self.retain(task)

if __name__=="__main__":
    unittest.main(verbosity=2)
