import json
import os
import socket
import unittest
from rdte.r76.test_service import Fixtures
from rdte.r70.service import UnixServer, Refused
from rdte.r75.custody import owner_lease, proc_occurrence
from rdte.r81.restart import reclaim, SOCK, PROOF

class Guards(Fixtures):
    def test_refusals(self):
        self.start()
        self.process.kill()
        self.process.wait(timeout=5)
        self.process=None
        p=self.root/SOCK
        w=self.root/PROOF
        original=p.lstat()
        raw=w.read_bytes()
        d=json.loads(raw)
        with owner_lease(self.root) as fd:
            with self.assertRaisesRegex(Refused,"SOCKET_ALREADY_PRESENT"):
                UnixServer(p,{},self.control,self.foundry,self.token,None)
            def reject():
                with self.assertRaises((RuntimeError, ValueError, OSError)):
                    reclaim(self.root,fd,self.source)
                self.assertTrue(os.path.samestat(original,p.lstat()))
            saved=self.root/"saved"
            w.rename(saved)
            reject()
            w.symlink_to(saved)
            reject()
            w.unlink()
            saved.rename(w)
            for patch in [dict(source="bad"),dict(socket=[0,0,0]),dict(lease=[0,0]),
                          dict(pid=os.getpid(),ticks=proc_occurrence(os.getpid())["start_ticks"])]:
                w.write_text(json.dumps(dict(d,**patch)))
                reject()
            w.write_bytes(raw)
            p.rename(saved)
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as other:
                other.bind(str(p))
                p.chmod(0o600)
                other.listen()
                original=p.lstat()
                reject()
                self.assertEqual(w.read_bytes(),raw)
