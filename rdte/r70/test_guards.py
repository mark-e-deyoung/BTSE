"""R70 standalone security/lifecycle tests without native torrent or real provider."""
from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest

from rdte.r70.service import (
    Diagnostics, Refused, TASKS_SCHEMA, create_server, private_root, read_config,
)
import http.client

class UnixConnection(http.client.HTTPConnection):
    def __init__(self,path,timeout=3):
        super().__init__("localhost",timeout=timeout)
        self.path=path
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.path))

CONTROL=os.environ.get("BTSE_R70_CONTROL","")
FOUNDRY=os.environ.get("BTSE_R70_FOUNDRY","")


class GuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not CONTROL or not FOUNDRY or not Path(CONTROL).is_file():
            raise RuntimeError("Source-pinned Go/Foundry test inputs required")

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="btse-r70-guards-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        os.chmod(self.root,0o700)
        self.registry=self.root/"registry.json"
        state=self.root/"state";state.mkdir()
        self.stage=self.root/"stage"
        paths={}
        for name in ("manifest","journal","anchor"):
            path=self.root/(name+".json")
            path.write_text('{"synthetic_only":true}\n')
            paths[name]=path
        self.row={
            "id":"a","work":"test-work","attempt_label":"first",
            "request":"fixture-request","epoch":1,
            "state":str(state),"stage":str(self.stage),
            "manifest":str(paths["manifest"]),
            "journal":str(paths["journal"]),
            "anchor":str(paths["anchor"])
        }
        self.write()

    def write(self,task=None):
        data={"schema":TASKS_SCHEMA,"tasks":[task or self.row]}
        self.registry.write_text(json.dumps(data,sort_keys=True)+"\n")

    def test_strict_owned_config_refuses_escape_and_symlinks(self):
        self.assertIn("a",read_config(self.registry,self.root))
        bad=dict(self.row,id="../escape")
        self.write(bad)
        with self.assertRaisesRegex(Refused,"TASK_ID_REFUSED"):
            read_config(self.registry,self.root)
        foreign=Path(self.temp.name).parent/"external-provider"
        bad=dict(self.row,manifest=str(foreign))
        self.write(bad)
        with self.assertRaisesRegex(Refused,"NON_OWNED_PATH"):
            read_config(self.registry,self.root)
        path=self.root/"symlink"
        path.symlink_to(self.root/"manifest.json")
        bad=dict(self.row,manifest=str(path))
        self.write(bad)
        with self.assertRaisesRegex(Refused,"SYMLINK_PATH_REFUSED"):
            read_config(self.registry,self.root)

    def test_config_duplicated_or_invalid_request_refused(self):
        self.registry.write_text('{"schema":"'+TASKS_SCHEMA+'","tasks":[],"tasks":[]}')
        with self.assertRaisesRegex(Refused,"DUPLICATE_CONFIG_KEY"):
            read_config(self.registry,self.root)
        self.write()
        bad=dict(self.row,epoch=True)
        self.write(bad)
        with self.assertRaisesRegex(Refused,"DUPLICATE_OR_INVALID_TASK"):
            read_config(self.registry,self.root)
        self.write()
        payload=json.loads(self.registry.read_text())
        payload["tasks"]=payload["tasks"]*9
        self.registry.write_text(json.dumps(payload))
        with self.assertRaisesRegex(Refused,"CONFIG_SHAPE_REFUSED"):
            read_config(self.registry,self.root)

    def test_private_root_requires_exact_owner_and_mode(self):
        self.assertEqual(private_root(self.root),self.root)
        os.chmod(self.root,0o755)
        with self.assertRaisesRegex(Refused,"PRIVATE_ROOT_OWNERSHIP_REFUSED"):
            private_root(self.root)
        os.chmod(self.root,0o700)
        alias=Path(self.root/"alias")
        alias.symlink_to(self.root)
        with self.assertRaisesRegex(Refused,"PRIVATE_ROOT_REFUSED"):
            private_root(alias)

    def test_mandatory_generated_guard_and_secret_length_refused(self):
        original=os.getenv("BTSE_R70_GENERATED_ONLY")
        os.environ["BTSE_R70_GENERATED_ONLY"]="0"
        try:
            with self.assertRaisesRegex(Refused,"SYNTHETIC_GUARD_REFUSED"):
                create_server(self.root,self.registry,Path(FOUNDRY),Path(CONTROL),
                              "a"*40,Diagnostics())
            self.assertFalse((self.root/"btse-r70.sock").exists())
        finally:
            if original is None:
                os.environ.pop("BTSE_R70_GENERATED_ONLY",None)
            else:os.environ["BTSE_R70_GENERATED_ONLY"]=original
        with self.assertRaisesRegex(Refused,"LOCAL_TOKEN_REFUSED"):
            create_server(self.root,self.registry,Path(FOUNDRY),Path(CONTROL),
                          "short",Diagnostics())

    def test_observer_logging_never_implies_worker_or_native_permissions(self):
        records=[]
        log=Diagnostics(emit=records.append,verbosity="error",heartbeat_ms=100)
        log.event("READ_STATUS","request",level="info")
        self.assertEqual(records,[])
        log.event("UNAUTHORIZED","request",level="error")
        self.assertEqual(len(records),1)
        item=json.loads(records[0])
        self.assertEqual(item["worker_liveness"],"UNKNOWN")
        self.assertFalse(item["native_authority"])
        self.assertNotIn("authorization",str(item).lower())
        for heartbeat in (0,99,300001):
            with self.subTest(heartbeat=heartbeat),self.assertRaises(Refused):
                Diagnostics(heartbeat_ms=heartbeat)


    def test_long_running_host_local_observer_diagnostic_memory_is_bounded(self):
        seen=[]
        diagnostics=Diagnostics(emit=lambda _: None,verbosity="info",heartbeat_ms=100)
        for _ in range(1200):
            diagnostics.event("SERVER_OBSERVER_ALIVE","heartbeat",level="info")
        self.assertEqual(len(diagnostics.events),1024)
        self.assertEqual(diagnostics.seq,1200)
        self.assertEqual(diagnostics.events[0]["sequence"],177)
        self.assertEqual(diagnostics.events[-1]["sequence"],1200)
        self.assertTrue(all(not row["native_authority"] and
                            row["worker_liveness"]=="UNKNOWN" for row in diagnostics.events))

    def test_actual_subprocess_sigterm_owns_exact_socket_and_removes_only_its_inode(self):
        token=secrets.token_hex(32)
        env=dict(os.environ,BTSE_R70_LOCAL_TOKEN=token,
                 BTSE_R70_GENERATED_ONLY="1",
                 BTSE_R66_GENERATED_ONLY="1",
                 BTSE_R68_STATUS_VIEW="1")
        cmd=[sys.executable,"-m","rdte.r70.service",
             "--root",str(self.root),"--registry",str(self.registry),
             "--foundry",FOUNDRY,"--control",CONTROL,
             "--heartbeat-ms","100","--verbosity","error"]
        p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                           text=True,env=env)
        sockpath=self.root/"btse-r70.sock"
        try:
            until=time.monotonic()+10
            while not sockpath.exists() and time.monotonic()<until:
                if p.poll() is not None:
                    _,err=p.communicate(timeout=2)
                    self.fail("service exited before bind "+err[-350:])
                time.sleep(.025)
            self.assertTrue(sockpath.exists())
            s=sockpath.lstat()
            self.assertTrue(stat.S_ISSOCK(s.st_mode))
            self.assertEqual(s.st_mode&0o077,0)
            conn=UnixConnection(sockpath)
            try:
                conn.request("GET","/healthz",headers={
                    "Authorization":"Bearer "+token})
                resp=conn.getresponse()
                self.assertEqual(resp.status,200)
                self.assertEqual(json.loads(resp.read())["worker_liveness"],"UNKNOWN")
            finally:conn.close()
            # No task authorization or provider command was used in this test.
            p.send_signal(signal.SIGTERM)
            stdout,stderr=p.communicate(timeout=6)
            self.assertEqual(p.returncode,0,stderr[-450:])
            self.assertFalse(sockpath.exists())
            self.assertNotIn(token,stdout)
            self.assertNotIn(token,stderr)
            self.assertTrue(self.registry.is_file())
        finally:
            if p.poll() is None:
                p.kill()
                p.communicate(timeout=4)


if __name__=="__main__":
    unittest.main(verbosity=2)
