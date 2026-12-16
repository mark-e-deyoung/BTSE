import hashlib
import json
import os
from unittest.mock import patch
import zipfile
from rdte.r88.test_rolling import Rolling

SIZE=2107384

class Boundary(Rolling):
    def test_limit(self):
        for limit in ("0","-1","bad",str(SIZE-1)):
            with patch.dict(os.environ,BTSE_FIXTURE_STAGE_BYTES=limit):
                self.start()
                self.assertEqual(self.admit("job-0001"),(409,{"error":"STAGE_BUDGET"}))
                self.assertFalse((self.root/"job-0001").exists())
                self.stop()
        with patch.dict(os.environ,BTSE_FIXTURE_STAGE_BYTES=str(8*SIZE)):
            self.start()
            self.wave(1)
            self.stop()
        for limit in (8*SIZE,9*SIZE-1):
            with patch.dict(os.environ,BTSE_FIXTURE_STAGE_BYTES=str(limit)):
                self.start()
                self.assertEqual(self.admit("job-0001")[0],200)
                self.assertEqual(self.admit("job-0009"),(409,{"error":"STAGE_BUDGET"}))
                self.assertFalse((self.root/"job-0009").exists())
                self.stop()

class Archive(Rolling):
    @patch.dict(os.environ,BTSE_FIXTURE_STAGE_BYTES=str(9*SIZE),BTSE_R90_RECLAIM_FIXTURE="1")
    def test_verified_copy(self):
        from rdte.r65.test_full_transfer import fixture_files
        self.start()
        self.wave(1)
        self.assertEqual(self.admit("job-0009")[0],201)
        self.wait(lambda:self.completed("job-0009"))
        self.stop()
        names=["job-%04d"%i for i in range(1,10)]
        self.retain(names)
        receipts={}
        path=self.root/"stage.zip"
        with zipfile.ZipFile(path,"x") as z:
            for task in names:
                d=self.root/task
                (self.out/(task+"-tasks.json")).write_bytes((d/"state/tasks.json").read_bytes())
                for rel,data in fixture_files():
                    key=task+"/"+rel
                    raw=(d/"work/staging/generated"/rel).read_bytes()
                    self.assertEqual(raw,data)
                    receipts[key]=hashlib.sha256(raw).hexdigest()
                    z.writestr(key,raw)
        with zipfile.ZipFile(path) as z:
            self.assertCountEqual(z.namelist(),receipts.keys())
            self.assertIsNone(z.testzip())
            self.assertEqual(sum(m.file_size for m in z.infolist()),9*SIZE)
            for key,digest in receipts.items():
                self.assertEqual(hashlib.sha256(z.read(key)).hexdigest(),digest)
        (self.out/"archive-readback.json").write_text(json.dumps(receipts,sort_keys=True))
        path.unlink()
        self.start()
        self.assertEqual(self.admit("job-0010"),(409,{"error":"STAGE_BUDGET"}))
        for name in names:
            self.assertEqual(self.admit(name)[0],200)
            self.assertEqual(self.completed(name)["attempt"],1)
        self.stop()
