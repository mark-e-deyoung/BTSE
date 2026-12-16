import json
import os
import time
from unittest.mock import patch
from rdte.r88.test_rolling import Rolling

class Refill(Rolling):
    @patch.dict(os.environ,BTSE_ROLLING_LIMIT="64",BTSE_R90_RECLAIM_FIXTURE="1")
    def test_refill_and_restart(self):
        names=["job-%04d"%i for i in range(1,65)]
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
            if i in (19,39,59):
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
        self.assertEqual(self.admit("job-0065"),(409,{"error":"INVENTORY_BUDGET"}))
        self.stop()
        self.start()
        for name in names:
            self.assertEqual(self.admit(name)[0],200)
            self.assertEqual(self.completed(name)["attempt"],1)
        self.stop()
        from rdte.r65.test_full_transfer import fixture_files
        retained=0
        for name in names:
            work=self.root/name/"work"
            for rel,data in fixture_files():
                self.assertEqual((work/"staging"/"generated"/rel).read_bytes(),data)
            extra=[work/k/"generated"/rel for k in ("download","seed") for rel,_ in fixture_files()]
            if not any(os.path.lexists(p) for p in extra):
                retained+=1
            else:
                self.assertTrue(all(p.is_file() for p in extra))
        self.assertEqual(retained,56)
        (self.out/"storage.json").write_text(json.dumps(dict(retained=retained,
            duplicate_bytes_removed=retained*2*2107384,remaining_staged_bytes=64*2107384)))
        self.retain(names)
        for name in names:
            if name in frozen:
                self.assertEqual(frozen[name],(self.root/name/"foundry.jsonl").read_bytes())
            (self.out/(name+"-tasks.json")).write_bytes((self.root/name/"state"/"tasks.json").read_bytes())
        (self.out/"refill.json").write_text(json.dumps(samples))

class Drift(Rolling):
    @patch.dict(os.environ,BTSE_R90_RECLAIM_FIXTURE="1")
    def test_partial_cleanup_and_untrusted_copy(self):
        self.start()
        self.wave(1)
        work=self.root/"job-0001"/"work"
        first=work/"seed/generated/catalog/readme.txt"
        last=work/"download/generated/payload.bin"
        saved=work/"saved"
        last.rename(saved)
        last.symlink_to(saved)
        self.assertEqual(self.admit("job-0009")[0],409)
        self.assertTrue(first.is_file() and last.is_symlink())
        last.unlink()
        saved.rename(last)
        first.unlink()
        self.assertEqual(self.admit("job-0009")[0],201)
        self.assertFalse(last.exists())
        self.wait(lambda:self.completed("job-0009"))
        self.stop()
