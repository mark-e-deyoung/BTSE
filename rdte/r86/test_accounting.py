"""Linux generated fixture. Interruption hooks exist only in the test child."""
import json
import os
import subprocess
import sys
from pathlib import Path
from rdte.r84.test_supervisor import Harness
from rdte.r81.restart import SOCK, PROOF

SCRIPT="""
import sys,os,linecache
from pathlib import Path
from rdte.r84 import supervisor
marker=sys.argv.pop(1)
if marker.startswith("race-"):
    Path(marker).touch()
    if sys.stdin.buffer.read(1)!=b"G":sys.exit(90)
elif marker:
    def trace(frame,event,arg):
        if event=="line" and frame.f_code.co_name=="supervise":
            if linecache.getline(frame.f_code.co_filename,frame.f_lineno).strip()==marker:
                os._exit(87)
        return trace
    sys.settrace(trace)
sys.exit(supervisor.main())
"""

class Cases(Harness):
    def begin(self,label,marker=""):
        self.log=self.out/(label+".jsonl")
        with self.log.open("w") as stream:
            self.sup=subprocess.Popen([sys.executable,"-c",SCRIPT,marker,
                "--root",str(self.root),"--source",self.source,"--control",str(self.control),
                "--foundry",str(self.foundry),"--verbosity","error"],cwd=self.root,
                stdin=subprocess.PIPE,stdout=stream,
                env=dict(os.environ,BTSE_R76_LOCAL_TOKEN=self.token))
        self.addCleanup(self.retire,self.sup)
        return self.sup,self.log

    @staticmethod
    def retire(p):
        p.stdin.close()
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=85)

    def verify_next(self,label,generation):
        self.begin(label)
        self.ready(1)
        self.assertEqual(self.events()[0]["generation"],generation)
        self.sup.terminate()
        self.assertEqual(self.sup.wait(timeout=15),0)
        self.assertFalse(os.path.lexists(self.root/SOCK) or os.path.lexists(self.root/PROOF))
        self.assertFalse(list(self.root.glob("job-*")))

    def slot(self,n=1):
        return self.root/".r85-supervisor"/str(n)

class Race(Cases):
    def test_four_contenders(self):
        children=[self.begin("actor-"+str(i),"race-"+str(i)) for i in range(4)]
        self.wait(lambda:len(list(self.root.glob("race-*")))==4,15)
        for p,_ in children:
            p.stdin.write(b"G")
            p.stdin.flush()
        self.wait(lambda:sum(p.poll() is not None for p,_ in children)>=3,15)
        winners=[x for x in children if x[0].poll() is None]
        self.assertEqual(len(winners),1)
        self.sup,self.log=winners[0]
        self.ready(1)
        for p,path in children:
            if p is not self.sup:
                self.assertEqual(p.returncode,2)
                self.assertEqual(json.loads(path.read_text())["event"],"supervisor_busy")
        self.assertTrue(self.slot().is_file())
        self.assertFalse(self.slot(2).exists())
        self.sup.terminate()
        self.terminal(0,"stopped",1)
        self.assertFalse(self.slot().exists())

class Reserve(Cases):
    def test_reserved_before_spawn(self):
        self.begin("reserved","saved=slot_identity(slot,record(generation))")
        self.assertEqual(self.sup.wait(timeout=15),87)
        self.assertEqual(self.events(),[])
        self.assertFalse(os.path.lexists(self.root/SOCK))
        raw=self.slot().read_bytes()
        self.assertEqual(json.loads(raw)["slot"],1)
        self.verify_next("next",2)
        self.assertEqual(self.slot().read_bytes(),raw)
        (self.out/"reserved.json").write_bytes(raw)

class Release(Cases):
    def test_before_and_after_unlink(self):
        for label,marker,used in [("before","slot.unlink()",True),
                                  ("after","syncdir(ledger)",False)]:
            self.begin(label,marker)
            self.ready(1)
            self.sup.terminate()
            self.assertEqual(self.sup.wait(timeout=15),87)
            self.assertEqual(self.events()[-1]["code"],0)
            self.assertEqual(self.slot(1 if used else 2).exists(),used)
            self.assertTrue(self.slot().exists())
            self.verify_next(label+"-next",2)

class Replace(Cases):
    def test_identical_replacement_retained(self):
        self.begin("replacement")
        self.ready(1)
        p=self.slot()
        old=self.root/"saved"
        p.rename(old)
        p.write_bytes(old.read_bytes())
        p.chmod(0o600)
        replacement=p.lstat()
        self.sup.terminate()
        self.terminal(2,"custody_refused",1)
        self.assertTrue(os.path.samestat(replacement,p.lstat()))
        self.assertEqual(p.read_bytes(),old.read_bytes())
