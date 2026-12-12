"""R71 independent hosted ingress falsifiers; no provider/network or task mutation."""
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest

from rdte.r70.service import Diagnostics, Refused, UnixServer, owned

TOKEN="generated-local-only-"+"x"*32

class CustodyTests(unittest.TestCase):
    def test_dotdot_cannot_escape_owned_root(self):
        with tempfile.TemporaryDirectory() as d:
            parent=Path(d)
            root=parent/"owned";root.mkdir(mode=0o700)
            target=parent/"external";target.write_text("synthetic")
            with self.assertRaisesRegex(Refused,"NON_OWNED_PATH"):
                owned(root/".."/"external",root)
            self.assertEqual(target.read_text(),"synthetic")

    def test_mandatory_observer_pulse_at_error_verbosity(self):
        records=[]
        log=Diagnostics(emit=records.append,verbosity="error",heartbeat_ms=100)
        log.event("OBSERVER_START","startup")
        log.event("READ_STATUS","request")
        log.event("SERVER_OBSERVER_ALIVE","heartbeat")
        log.event("OBSERVER_STOP","shutdown")
        rows=[json.loads(r) for r in records]
        self.assertEqual([r["code"] for r in rows],[
            "OBSERVER_START","SERVER_OBSERVER_ALIVE","OBSERVER_STOP"])
        self.assertTrue(all(r["worker_liveness"]=="UNKNOWN" and
                            not r["native_authority"] for r in rows))

class ActualUnixTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.sock=self.root/"btse-r70.sock"
        self.log=Diagnostics(verbosity="error",heartbeat_ms=100)
        self.service=UnixServer(self.sock,{},self.root/"unused-control",
                                self.root/"unused-foundry",TOKEN,self.log)
        self.service.begin()
        self.thread=threading.Thread(target=self.service.serve_forever,
                                     kwargs={"poll_interval":0.05},daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.service.close_owned()
        self.thread.join(3)
        self.assertFalse(self.thread.is_alive())
        self.assertFalse(self.sock.exists())

    def connect(self):
        sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        sock.settimeout(4)
        sock.connect(str(self.sock))
        self.addCleanup(sock.close)
        return sock

    def request(self,headers):
        sock=self.connect()
        sock.sendall(b"GET /healthz HTTP/1.0\r\n"+headers+b"\r\n")
        data=b""
        while True:
            chunk=sock.recv(4096)
            if not chunk:break
            data+=chunk
        sock.close()
        return data

    def auth(self):
        return b"Authorization: Bearer "+TOKEN.encode()+b"\r\n"

    def test_duplicate_content_length_rejected(self):
        raw=self.request(self.auth()+b"Content-Length: 0\r\nContent-Length: 1\r\n")
        self.assertIn(b"HTTP/1.0 400 ",raw)

    def test_duplicate_authorization_rejected(self):
        raw=self.request(self.auth()+b"Authorization: Bearer other\r\n")
        self.assertIn(b"HTTP/1.0 401 ",raw)

    def test_non_ascii_authorization_refused_without_exception_response(self):
        raw=self.request(b"Authorization: Bearer \xff\r\n")
        self.assertIn(b"HTTP/1.0 401 ",raw)

    def test_idle_socket_retires_then_healthy_client_can_read(self):
        idle=self.connect()
        idle.sendall(b"GET /healthz HTTP/1.0\r\n")
        self.assertEqual(idle.recv(1024),b"")
        raw=self.request(self.auth())
        self.assertIn(b"HTTP/1.0 200 ",raw)
        self.assertIn(b'"worker_liveness":"UNKNOWN"',raw)

    def test_actual_observer_pulse_not_suppressed_by_error_verbosity(self):
        until=time.monotonic()+3
        while time.monotonic()<until:
            with self.log.lock:
                rows=list(self.log.events)
            if any(r["code"]=="SERVER_OBSERVER_ALIVE" for r in rows):break
            time.sleep(.025)
        self.assertTrue(any(r["code"]=="SERVER_OBSERVER_ALIVE" for r in rows))
        self.assertTrue(all(r["worker_liveness"]=="UNKNOWN" for r in rows))

if __name__=="__main__":
    unittest.main(verbosity=2)
