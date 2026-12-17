"""Isolated generated workload acceptance. No admission override."""
import json
import os
import time
from unittest.mock import patch
from rdte.r88.test_rolling import Rolling

class Flow(Rolling):
    def health(self):
        code,h=self.call("GET","/healthz")
        self.assertEqual(code,200)
        self.assertFalse(h["reconciliation_required"] or h["native_admission"])
        self.assertLessEqual(h["max_observed"],2)
        return h

    def record(self,**row):
        with (self.out/"timeline.jsonl").open("a") as log:
            log.write(json.dumps(dict(seconds=round(time.monotonic()-self.begin,3),**row))+"\n")

    def snapshot(self,names):
        self.retain(names)
        for name in names:
            (self.out/(name+"-tasks.json")).write_bytes((self.root/name/"state/tasks.json").read_bytes())

    def test_window(self):
        lane=os.environ["R75_LANE"]
        duration={"Soak30":1800,"Soak120":7200}.get(lane,0)
        n=64 if duration else 24
        names=["job-%04d"%i for i in range(1,n+1)]
        with patch.dict(os.environ,BTSE_ROLLING_LIMIT="64" if duration else "40",
                        BTSE_R90_RECLAIM_FIXTURE="1",BTSE_FIXTURE_STAGE_BYTES=str(n*2107384)):
            self.start()
            self.begin=time.monotonic()
            pid=self.process.pid
            for i,name in enumerate(names):
                if i>=6 and i!=8:
                    self.wait(lambda:self.completed(names[i-6]))
                if duration and i>=8:
                    due=self.begin+duration*(i-7)/(n-8)
                    while time.monotonic()<due:
                        self.assertEqual(self.process.pid,pid)
                        self.assertIsNone(self.process.poll())
                        self.record(heartbeat=self.health())
                        time.sleep(min(10,max(0,due-time.monotonic())))
                code,row=self.admit(name)
                if code==409:
                    h=self.health()
                    self.record(task=name,refusal=row,health=h)
                    self.assertEqual(row,{"error":"INVENTORY_BUDGET"})
                    self.assertEqual(h["enrolled"]-h["retained"],8)
                    self.assertFalse((self.root/name).exists())
                    # Await verified work, never replay a dispatched task.
                    def capacity():
                        for prior in names[:i]:
                            if prior==names[2]: continue
                            if self.completed(prior):
                                status,result=self.admit(name)
                                if status==201:return True
                                self.assertEqual((status,result),(409,{"error":"INVENTORY_BUDGET"}))
                                self.assertFalse((self.root/name).exists())
                                return False
                        return False
                    self.wait(capacity,timeout=25)
                else:
                    self.assertEqual(code,201,row)
                if i==2:
                    self.assertEqual(self.call("PUT","/v1/tasks/"+name+"/cancel")[0],200)
                if not duration and i in (9,17):
                    self.stop()
                    self.start()
                if i%4==0:self.assertEqual(self.admit(name)[0],200)
                self.record(admitted=name)
            for name in names:
                if name!=names[2]:
                    self.assertEqual(self.wait(lambda:self.completed(name))["attempt"],1)
            self.wait(lambda:self.health()["active"]==0)
            self.record(drained=self.health())
            self.assertGreaterEqual(time.monotonic()-self.begin,duration)
            self.stop()
            self.start()
            self.assertEqual(self.admit("job-%04d"%(n+1)),(409,{"error":"STAGE_BUDGET"}))
            self.assertEqual(self.call("GET","/v1/tasks/job-0003/status")[1]["state"],"CANCELLED")
            self.stop()
            self.snapshot(names)
