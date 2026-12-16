"""Process interruption probes for private, cooperating Linux fixtures."""
import os
import subprocess
import sys
from rdte.r76.test_service import Fixtures
from rdte.r81.restart import SOCK, PROOF

class Harness(Fixtures):
    def launch(self, boundary=""):
        script = """
import os, sys, linecache
from rdte.r76 import service
marker=sys.argv.pop(1)
def trace(frame,event,arg):
    if event=="line" and frame.f_code.co_name in ("publish","reclaim"):
        if linecache.getline(frame.f_code.co_filename,frame.f_lineno).strip()==marker:
            os._exit(87)
    return trace
if marker:
    sys.settrace(trace)
sys.exit(service.main())
"""
        p=subprocess.run([sys.executable,"-c",script,boundary,"--root",str(self.root),
            "--control",str(self.control),"--foundry",str(self.foundry),"--source",self.source],
            capture_output=True,timeout=12,env=dict(os.environ,BTSE_R76_LOCAL_TOKEN=self.token))
        self.assertEqual(p.returncode,87 if boundary else 2,p.stderr)
        if not boundary:
            self.assertIn(b"R76_SERVICE_RECONCILIATION_REQUIRED",p.stdout)

    def blocked(self, survivor, missing):
        path=self.root/survivor
        st=path.lstat()
        raw=path.read_bytes() if path.is_file() else None
        for _ in range(2):
            self.assertFalse(os.path.lexists(self.root/missing))
            self.launch()
            self.assertTrue(os.path.samestat(st,path.lstat()))
            self.assertFalse(os.path.lexists(self.root/missing))
            if raw is not None:
                self.assertEqual(path.read_bytes(),raw)
            self.assertFalse(list(self.root.glob("job-*")))

class Publication(Harness):
    def test_exit_after_bind_before_proof(self):
        self.launch("write_json(root/PROOF, d)")
        self.assertTrue((self.root/SOCK).is_socket())
        self.blocked(SOCK,PROOF)

class Removal(Harness):
    def test_exit_after_socket_unlink(self):
        self.start()
        self.process.kill()
        self.process.wait(timeout=5)
        self.process=None
        raw=(self.root/PROOF).read_bytes()
        self.launch("proof.unlink()")
        self.assertEqual((self.root/PROOF).read_bytes(),raw)
        self.blocked(PROOF,SOCK)

class Drift(Harness):
    def test_replaced_proof_survives_graceful_stop(self):
        self.start()
        sock=(self.root/SOCK).lstat()
        proof=self.root/PROOF
        old=self.root/"old"
        proof.rename(old)
        proof.write_bytes(old.read_bytes())
        proof.chmod(0o600)
        replacement=proof.lstat()
        self.process.terminate()
        rc=self.process.wait(timeout=12)
        self.process=None
        self.assertEqual(rc,2)
        self.assertTrue(os.path.samestat(sock,(self.root/SOCK).lstat()))
        self.assertTrue(os.path.samestat(replacement,proof.lstat()))
        self.assertEqual(proof.read_bytes(),old.read_bytes())
