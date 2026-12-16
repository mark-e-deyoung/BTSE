import json
import os
import time
from unittest.mock import patch
from rdte.r88.test_rolling import Rolling

class Flow(Rolling):
    @patch.dict(os.environ,BTSE_ROLLING_LIMIT="40")
    def test_refill_and_restart(self):
        names=["job-%04d"%i for i in range(1,41)]
        self.start()
        samples=[]
        start=time.monotonic()
        frozen={}
        for i,name in enumerate(names):
            if i>=6:
                old=names[i-6]
                self.wait(lambda:self.completed(old))
                frozen[old]=(self.root/old/"foundry.jsonl").read_bytes()
            self.assertEqual(self.admit(name)[0],201)
            if i==19:
                self.wait(lambda:self.call("GET","/healthz")[1]["active"]>0)
                self.stop()
                self.start()
            if (i+1)%5==0:
                row=self.call("GET","/healthz")[1]
                self.assertEqual(row["enrolled"],i+1)
                self.assertLessEqual(row["enrolled"]-row["retained"],8)
                self.assertLessEqual(row["max_observed"],2)
                samples.append(dict(row,seconds=time.monotonic()-start))
        for name in names:
            self.assertEqual(self.wait(lambda:self.completed(name))["attempt"],1)
        self.wait(lambda:self.call("GET","/healthz")[1]["active"]==0)
        self.assertEqual(self.admit("job-0041"),(409,{"error":"INVENTORY_BUDGET"}))
        self.stop()
        self.start()
        for name in names:
            self.assertEqual(self.admit(name)[0],200)
            self.assertEqual(self.completed(name)["attempt"],1)
        self.stop()
        self.retain(names)
        for name in names:
            if name in frozen:
                self.assertEqual(frozen[name],(self.root/name/"foundry.jsonl").read_bytes())
            (self.out/(name+"-tasks.json")).write_bytes((self.root/name/"state"/"tasks.json").read_bytes())
        (self.out/"refill.json").write_text(json.dumps(samples))
