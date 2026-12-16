"""Supervisor termination, restart accounting and competing launches."""
import json
import os
import select
import signal
import subprocess
from rdte.r84.test_supervisor import Harness
from rdte.r75.custody import proc_occurrence, owner_lease
from rdte.r81.restart import SOCK, PROOF

class Checks(Harness):
    def other(self,label,code,event):
        result=subprocess.run(self.sup.args,capture_output=True,timeout=8,
            env=dict(os.environ,BTSE_R76_LOCAL_TOKEN=self.token))
        (self.out/(label+".jsonl")).write_bytes(result.stdout)
        self.assertEqual(result.returncode,code,result.stderr)
        rows=[json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([x["event"] for x in rows],[event])
        self.assertFalse(rows[0]["task_retry_authorized"])

class Survivor(Checks):
    def test_owner_survives_supervisor_and_excludes_duplicate(self):
        self.launch()
        d=self.ready(1)
        fd=os.pidfd_open(d["pid"])
        try:
            occ=proc_occurrence(d["pid"])
            self.assertEqual((occ["parent"],occ["start_ticks"]),(self.sup.pid,d["ticks"]))
            self.other("live",2,"supervisor_busy")
            self.sup.kill()
            self.assertEqual(self.sup.wait(timeout=5),-9)
            self.other("orphan",2,"supervisor_busy")
            self.assertEqual(self.call("GET","/healthz")[0],200)
            self.assertEqual(json.loads((self.root/PROOF).read_bytes()),d)
            self.assertEqual(self.admit("job-0001")[0],201)
            self.wait(lambda:self.completed("job-0001"))
            self.wait(lambda:self.call("GET","/healthz")[1]["active"]==0)
            self.retain(["job-0001"])
        finally:
            try:
                signal.pidfd_send_signal(fd,signal.SIGTERM)
                self.assertTrue(select.select([fd],[],[],15)[0])
            finally:
                os.close(fd)
        self.assertFalse(os.path.lexists(self.root/SOCK) or os.path.lexists(self.root/PROOF))
        with owner_lease(self.root):
            pass
        self.log.rename(self.out/"lost.jsonl")
        self.launch()
        self.wait(lambda:any(x["event"]=="spawn" for x in self.events()),5)
        self.assertEqual(self.events()[0]["generation"],2)
        self.wait(lambda:(self.root/PROOF).exists(),5)
        self.wait(lambda:self.completed("job-0001"))
        self.sup.terminate()
        self.assertEqual(self.sup.wait(timeout=15),0)
        self.assertEqual((self.out/"job-0001-foundry.jsonl").read_bytes(),
                         (self.root/"job-0001"/"foundry.jsonl").read_bytes())
        self.assertEqual([p.name for p in (self.root/".r85-supervisor").iterdir()
                          if p.name.isdigit()],["1"])

class Persistent(Checks):
    def test_exhaustion_survives_fresh_process(self):
        self.launch()
        for generation in range(1,4):
            self.interrupt(generation)
        self.terminal(3,"budget_exhausted",3)
        for i in range(2):
            self.other("exhausted-"+str(i),3,"budget_exhausted")
        for i in range(1,4):
            data=(self.root/".r85-supervisor"/str(i)).read_bytes()
            self.assertEqual(json.loads(data)["slot"],i)
            (self.out/("slot-"+str(i)+".json")).write_bytes(data)

class Corruption(Checks):
    def test_partial_record_refused(self):
        self.launch()
        self.interrupt(1)
        self.ready(2)
        self.sup.terminate()
        self.terminal(0,"stopped",2)
        first=self.root/".r85-supervisor"/"1"
        first.write_bytes(b"{")
        self.other("partial",2,"custody_refused")
        self.assertEqual(first.read_bytes(),b"{")
        self.assertFalse(os.path.lexists(self.root/SOCK))
