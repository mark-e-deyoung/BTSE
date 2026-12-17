"""Only disposable generated fixtures. Never delete authoritative stages."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile
from rdte.r88.test_rolling import Rolling
from rdte.r92.archive import expected, publish, verify

def restore(path,dest,digest):
    if hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
        raise ValueError("archive identity")
    hashes=verify(path)
    dest.mkdir(mode=0o700)
    with zipfile.ZipFile(path) as z:
        for key,want in hashes.items():
            target=dest/key
            target.parent.mkdir(parents=True,exist_ok=True)
            with target.open("xb") as f:
                f.write(z.read(key))
                f.flush()
                os.fsync(f.fileno())
            if hashlib.sha256(target.read_bytes()).hexdigest()!=want:
                raise ValueError("restore mismatch")
    return hashes

class Restore(Rolling):
    def test_roundtrip(self):
        self.start()
        self.wave(1)
        self.stop()
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            publish(self.root,base,"normal")
            path=base/"complete.zip"
            digest=hashlib.sha256(path.read_bytes()).hexdigest()
            with self.assertRaises(ValueError):restore(path,base/"bad","0"*64)
            self.assertFalse((base/"bad").exists())
            dest=base/"restored"
            subprocess.run([sys.executable,"-m","rdte.r95.restore",path,dest,digest],
                           check=True,timeout=45,cwd=Path(__file__).resolve().parents[2])
            with self.assertRaises(FileExistsError):restore(path,dest,digest)
            for key,want in expected().items():
                self.assertEqual(hashlib.sha256((dest/key).read_bytes()).hexdigest(),want)
            (self.out/"restore.json").write_text(json.dumps(dict(sha256=digest,files=expected())))
            (self.out/"generated.zip").write_bytes(path.read_bytes())
        self.start()
        for i in range(1,9):
            self.assertEqual(self.completed("job-%04d"%i)["attempt"],1)
        self.stop()

if __name__=="__main__":
    restore(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3])
