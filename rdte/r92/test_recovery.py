import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch
from rdte.r88.test_rolling import Rolling

class Recovery(Rolling):
    def test_crash(self):
        self.start()
        self.wave(1)
        self.stop()
        tool=Path(__file__).with_name("archive.py").resolve()
        def run(*args,code=0):
            p=subprocess.run([sys.executable,"-I",tool,*args],capture_output=True,timeout=30)
            self.assertEqual(p.returncode,code,p.stderr[-300:])
            return p.stdout
        for cut,rc in (("partial",71),("prepared",72),("published",73)):
            with tempfile.TemporaryDirectory() as d:
                dest=Path(d)
                final=dest/"complete.zip"
                tmp=dest/"candidate"
                run(cut,self.root,d,code=rc)
                if cut!="published":
                    self.assertFalse(final.exists())
                    run("verify",tmp,code=1 if cut=="partial" else 0)
                    tmp.rename(dest/"quarantine")
                    run("retry",self.root,d)
                else:
                    self.assertTrue(tmp.samefile(final))
                    tmp.unlink()
                receipt=run("verify",final)
                (self.out/(cut+".json")).write_bytes(receipt)
                run("retry",self.root,d,code=1)
                self.assertEqual(run("verify",final),receipt)
                with final.open("r+b") as f:
                    f.seek(100)
                    f.write(b"BAD")
                run("verify",final,code=1)
        self.start()
        for i in range(1,9):
            self.assertEqual(self.completed("job-%04d"%i)["attempt"],1)
        self.stop()

class Mixed(Rolling):
    @patch.dict(os.environ,BTSE_FIXTURE_STAGE_BYTES=str(24*2107384),BTSE_ROLLING_LIMIT="40",BTSE_R90_RECLAIM_FIXTURE="1")
    def test_pressure(self):
        names=["job-%04d"%i for i in range(1,25)]
        self.start()
        for i,name in enumerate(names):
            if i and i%6==0:
                for prior in names[i-6:i]:
                    if prior!=names[2]:
                        self.wait(lambda:self.completed(prior))
                self.wait(lambda:self.call("GET","/healthz")[1]["active"]==0)
            code,row=self.admit(name)
            if code!=201:
                self.fail((name,code,row,self.call("GET","/healthz")))
            if i==2:
                self.assertEqual(self.call("PUT","/v1/tasks/"+name+"/cancel")[0],200)
            if i in (9,15):
                self.stop()
                self.start()
            if i%4==0:
                self.assertEqual(self.admit(name)[0],200)
        for name in names:
            if name!=names[2]:
                self.wait(lambda:self.completed(name))
        self.stop()
        self.start()
        self.assertEqual(self.admit("job-0025"),(409,{"error":"STAGE_BUDGET"}))
        self.assertEqual(self.call("GET","/v1/tasks/job-0003/status")[1]["state"],"CANCELLED")
        self.stop()
        self.retain(names)
        for name in names:
            (self.out/(name+"-tasks.json")).write_bytes((self.root/name/"state/tasks.json").read_bytes())
