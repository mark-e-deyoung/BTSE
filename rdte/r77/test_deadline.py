"""Independent actual AF_UNIX paced-stream falsifiers; no task effects."""
import http.client
import contextlib
import io
import json
from pathlib import Path
import select
import socket
import tempfile
import threading
import time
import unittest
from rdte.r70.service import UnixServer, Diagnostics

TOKEN="generated-local-only-"+"a"*32

class Deadline(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.sock=self.root/"btse-r70.sock"
        self.log=Diagnostics(verbosity="error",heartbeat_ms=100)
        self.server=UnixServer(self.sock,{},self.root/"unused-control",self.root/"unused-foundry",TOKEN,self.log)
        self.server.begin()
        self.thread=threading.Thread(target=self.server.serve_forever,kwargs={"poll_interval":.05},daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
    def stop(self):
        self.server.close_owned()
        self.thread.join(3)
        self.assertFalse(self.thread.is_alive())
        self.assertFalse(self.sock.exists())
    def client(self):
        c=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        c.settimeout(3)
        c.connect(str(self.sock))
        self.addCleanup(c.close)
        return c
    def healthy(self):
        c=self.client()
        c.sendall(b"GET /healthz HTTP/1.0\r\nAuthorization: Bearer "+TOKEN.encode()+b"\r\n\r\n")
        raw=b""
        while True:
            data=c.recv(4096)
            if not data:break
            raw+=data
        c.close()
        self.assertIn(b"HTTP/1.0 200 ",raw)
        self.assertIn(b'"worker_liveness":"UNKNOWN"',raw)
    def test_paced_header_cannot_extend_transport_budget(self):
        c=self.client()
        c.sendall(b"GET /healthz HTTP/1.0\r\nX-Slow: ")
        start=time.monotonic()
        closed=False
        while time.monotonic()-start<6.2:
            if select.select([c],[],[],.20)[0]:
                if c.recv(4096)==b"":
                    closed=True;break
            try:c.sendall(b"x")
            except (BrokenPipeError,ConnectionResetError):
                closed=True;break
        elapsed=time.monotonic()-start
        self.assertTrue(closed,"paced header survived absolute transport budget")
        self.assertGreater(elapsed,2.2)
        self.assertLess(elapsed,6.2)
        until=time.monotonic()+2
        while time.monotonic()<until:
            with self.log.lock:rows=list(self.log.events)
            if any(r["code"]=="REQUEST_TRANSPORT_DEADLINE" for r in rows):break
            time.sleep(.025)
        self.assertEqual(sum(r["code"]=="REQUEST_TRANSPORT_DEADLINE" for r in rows),1)
        self.assertTrue(all(r["worker_liveness"]=="UNKNOWN" for r in rows))
        self.healthy()
    def test_disconnect_diagnostic_contains_no_raw_exception(self):
        capture=io.StringIO()
        with contextlib.redirect_stderr(capture):
            try:raise BrokenPipeError("private diagnostic detail")
            except BrokenPipeError:self.server.handle_error(None,None)
        self.assertEqual(capture.getvalue(),"")
        with self.log.lock:rows=list(self.log.events)
        self.assertTrue(any(r["code"]=="REQUEST_TRANSPORT_CLOSED" for r in rows))
        self.assertTrue(all("private diagnostic detail" not in json.dumps(r) for r in rows))

    def test_healthy_request_not_affected_by_other_slow_socket(self):
        slow=self.client()
        slow.sendall(b"GET /healthz HTTP/1.0\r\n")
        self.healthy()
        slow.close()
        self.healthy()

if __name__=="__main__":
    unittest.main(verbosity=2)
