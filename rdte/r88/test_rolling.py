"""Generated-only rolling admission with immutable terminal history."""
import json
import os
from unittest.mock import patch
from rdte.r76.test_service import Fixtures

class Rolling(Fixtures):
    def setUp(self):
        super().setUp()
        env=patch.dict(os.environ,BTSE_R88_ROLLING="1")
        env.start()
        self.addCleanup(env.stop)

    def wave(self,start):
        names=["job-%04d"%i for i in range(start,start+8)]
        for task in names:
            self.assertEqual(self.admit(task)[0],201)
        for task in names:
            self.assertEqual(self.wait(lambda:self.completed(task))["attempt"],1)
        self.wait(lambda:self.call("GET","/healthz")[1]["active"]==0)
        self.retain(names)
        for task in names:
            (self.out/(task+"-tasks.json")).write_bytes((self.root/task/"state"/"tasks.json").read_bytes())
        return names

class Capacity(Rolling):
    def test_three_waves(self):
        self.start()
        names=[]
        observed=[]
        for i in (1,9,17):
            names.extend(self.wave(i))
            health=self.call("GET","/healthz")[1]
            observed.append(health)
            self.assertEqual((health["enrolled"],health["retained"],health["inventory_limit"]),
                             (len(names),len(names)-8,24))
            self.assertLessEqual(health["max_observed"],2)
            if i==9:
                self.stop()
                self.start()
        self.assertEqual(self.admit("job-0025"),(409,{"error":"INVENTORY_BUDGET"}))
        self.stop()
        self.start()
        self.assertEqual(self.admit("job-0025"),(409,{"error":"INVENTORY_BUDGET"}))
        self.assertFalse(os.path.lexists(self.root/"job-0025"))
        for task in names:
            self.assertEqual(self.admit(task)[0],200)
            self.assertEqual(self.completed(task)["attempt"],1)
        self.stop()
        for task in names:
            for file in ("foundry.jsonl","anchor.json","state/tasks.json"):
                saved=self.out/(task+"-"+file.split("/")[-1])
                self.assertEqual((self.root/task/file).read_bytes(),saved.read_bytes())
        (self.out/"waves.json").write_text(json.dumps(observed))

class Evidence(Rolling):
    def test_missing_anchor_blocks_rollover(self):
        self.start()
        first=self.wave(1)[0]
        anchor=self.root/first/"anchor.json"
        saved=anchor.with_suffix(".held")
        anchor.rename(saved)
        try:
            self.assertEqual(self.admit("job-0009"),(409,{"error":"ENROLLMENT_RECONCILIATION_REQUIRED"}))
            self.assertFalse(os.path.lexists(self.root/"job-0009"))
        finally:
            saved.rename(anchor)
        self.assertEqual(self.admit("job-0009")[0],201)
        self.wait(lambda:self.completed("job-0009"))
        self.stop()
