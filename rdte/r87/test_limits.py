import json
import os
import subprocess
import sys
from unittest.mock import patch
from rdte.r76.test_service import Fixtures
from rdte.r86 import test_accounting as prior
from rdte.r81.restart import SOCK, PROOF

class Budget(prior.Cases):
    def check(self,label,status,count,source=None):
        def snapshot():
            return {p.name:(p.stat().st_ino,p.read_bytes()) for p in
                    (self.root/".r85-supervisor").glob("*") if p.is_file()}
        before=snapshot()
        result=subprocess.run([sys.executable,"-m","rdte.r87.inspect_budget",
            "--root",str(self.root),"--source",source or self.source],
            capture_output=True,timeout=8)
        self.assertEqual(result.returncode,0 if status=="EMPTY" else 2,result.stderr)
        d=json.loads(result.stdout)
        self.assertEqual((d["status"],d["consumed"]),(status,count))
        self.assertFalse(d["reset_authorized"] or d["launch_authorized"] or d["task_retry_authorized"])
        self.assertEqual(before,snapshot())
        (self.out/(label+".json")).write_bytes(result.stdout)

    def test_operator_inspection(self):
        self.check("absent","CUSTODY_REFUSED",None)
        self.assertFalse((self.root/".r85-supervisor").exists())
        self.begin("owner")
        self.ready(1)
        self.check("active","BUSY",None)
        self.sup.terminate()
        self.terminal(0,"stopped",1)
        self.check("clean","EMPTY",0)
        for n in range(1,4):
            self.begin("reserve-"+str(n),"saved=slot_identity(slot,record(generation))")
            self.assertEqual(self.sup.wait(timeout=10),87)
            self.check("used-"+str(n),"RESERVED" if n<3 else "EXHAUSTED",n)
        self.check("foreign","CUSTODY_REFUSED",None,"a"*40)
        self.slot(2).write_bytes(b"{")
        self.check("damaged","CUSTODY_REFUSED",None)

class Stop(prior.Cases):
    def test_signal_after_durable_reservation(self):
        script=prior.SCRIPT.replace("os._exit(87)","os.kill(os.getpid(),15)")
        with patch.object(prior,"SCRIPT",script):
            self.begin("stop","saved=slot_identity(slot,record(generation))")
        self.assertEqual(self.sup.wait(timeout=12),2)
        self.assertEqual([x["event"] for x in self.events()],["reservation_retained"])
        self.assertFalse(os.path.lexists(self.root/SOCK) or os.path.lexists(self.root/PROOF))
        raw=self.slot().read_bytes()
        self.verify_next("next",2)
        self.assertEqual(self.slot().read_bytes(),raw)
        (self.out/"reservation.json").write_bytes(raw)

class Saturation(Fixtures):
    def test_eight_then_refuse_ninth(self):
        names=["job-%04d"%i for i in range(1,9)]
        self.start()
        for name in names:
            self.assertEqual(self.admit(name)[0],201)
        def blocked():
            self.assertEqual(self.admit("job-0009"),(409,{"error":"INVENTORY_BUDGET"}))
            self.assertFalse(os.path.lexists(self.root/"job-0009"))
        blocked()
        for name in names:
            self.wait(lambda:self.completed(name))
        self.wait(lambda:self.call("GET","/healthz")[1]["active"]==0)
        health=self.call("GET","/healthz")[1]
        self.assertEqual((health["enrolled"],health["max_observed"]),(8,2))
        self.stop()
        self.retain(names)
        self.start()
        blocked()
        for name in names:
            self.assertEqual(self.admit(name)[0],200)
            self.assertEqual(self.completed(name)["attempt"],1)
        self.stop()
        for name in names:
            self.assertEqual((self.root/name/"foundry.jsonl").read_bytes(),
                             (self.out/(name+"-foundry.jsonl")).read_bytes())
            (self.out/(name+"-tasks.json")).write_bytes((self.root/name/"state"/"tasks.json").read_bytes())
        (self.out/"health.json").write_text(json.dumps(health))
