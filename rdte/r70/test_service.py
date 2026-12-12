"""R70 real generated BitTorrent VERIFIED + another durable UNKNOWN via Unix API."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import subprocess
import tempfile
import threading
import time
import unittest

from rdte.r65.test_full_transfer import fixture_files, manifest as generate_manifest
from rdte.r67.functional_trace import functional, identities, upstream
from rdte.r68.status import snapshot
from rdte.r70.service import Diagnostics, Refused, create_server, SCHEMA, TASKS_SCHEMA

CONTROL=os.environ.get("BTSE_R70_CONTROL","")
FOUNDRY=os.environ.get("BTSE_R70_FOUNDRY","")


class UnixConnection(http.client.HTTPConnection):
    def __init__(self,path,timeout=3):
        super().__init__("localhost",timeout=timeout)
        self.path=path
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.path))


class ServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (os.environ.get("BTSE_R70_GENERATED_ONLY")=="1"
                and os.environ.get("BTSE_R66_GENERATED_ONLY")=="1"
                and os.environ.get("BTSE_R68_STATUS_VIEW")=="1"):
            raise RuntimeError("R70 synthetic gates are required")
        cls.foundry=Path(FOUNDRY)
        cls.control=Path(CONTROL)
        if cls.control.name!="btse-r66-control" or not cls.control.is_file():
            raise RuntimeError("R70 original Go R26 control unavailable")
        cls.ev,cls.tr,cls.jo=upstream(cls.foundry)

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="btse-r70-private-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        os.chmod(self.root,0o700)
        self.token=secrets.token_hex(32)
        self.complete=self.root/"real-complete"
        self.complete.mkdir(mode=0o700)
        completed=functional(self.complete,self.foundry,self.control)
        self.assertEqual(completed["task_terminal"],"VERIFIED")
        self.assertEqual(completed["verified_bytes"],2_107_384)
        anchor1=self.complete/"external-anchor.json"
        anchor1.write_text(json.dumps(completed["journal_cursor"],sort_keys=True)+"\n")
        first={
            "id":"complete", "work":"btse-synthetic-functional",
            "attempt_label":"attempt-one","request":"r67-functional","epoch":1,
            "state":str(self.complete/"state"),
            "manifest":str(self.complete/"manifest.json"),
            "stage":str(self.complete/"work"/"staging"),
            "journal":str(self.complete/"foundry-events.jsonl"),
            "anchor":str(anchor1),
        }
        self.unknown=self.root/"old-unknown"
        self.unknown.mkdir(mode=0o700)
        (self.unknown/"state").mkdir()
        (self.unknown/"unused").mkdir()
        files=fixture_files()
        m,_,_=generate_manifest(files)
        mf=self.unknown/"manifest.json";mf.write_text(json.dumps(m,sort_keys=True)+"\n")
        self.unknown_request="r70-unknown"
        for op in ("prepare","claim","recover-exclusive"):
            args=[str(self.control),"--op",op,"--state-dir",str(self.unknown/"state"),
                 "--manifest",str(mf),"--stage",str(self.unknown/"unused"/"stage"),
                 "--request",self.unknown_request,"--epoch","1"]
            cp=subprocess.run(args,capture_output=True,text=True,timeout=10)
            self.assertEqual(cp.returncode,0,cp.stderr)
            if op=="recover-exclusive":
                self.assertEqual(json.loads(cp.stdout)["state"],"UNKNOWN")
        self.unknown_journal=self.unknown/"foundry-events.jsonl"
        rows=identities("unknown-work","attempt-one",self.ev)
        with self.jo.Journal.create(self.unknown_journal,rows) as journal:
            def emitter(i):
                def sink(line):
                    receipt=journal.ingest(line.encode(),time.monotonic_ns(),delivery="live")
                    self.assertEqual(receipt["disposition"],"ACCEPTED")
                return self.ev.Emitter(rows[i],{},sink)
            a=emitter(0);w=emitter(2)
            a.event("started","admission")
            a.event("admission","admission",outcome="accepted")
            a.event("terminal","dispatch",outcome="completed")
            w.event("started","runtime_realization")
            w.heartbeat("runtime_realization")
            w.event("terminal","reconciliation",outcome="unknown",code="effect_unknown")
            anchor2=journal.cursor()
        anchorfile=self.unknown/"external-anchor.json"
        anchorfile.write_text(json.dumps(anchor2,sort_keys=True)+"\n")
        second={
            "id":"unknown","work":"unknown-work","attempt_label":"attempt-one",
            "request":self.unknown_request,"epoch":1,
            "state":str(self.unknown/"state"),
            "manifest":str(mf),
            "stage":str(self.unknown/"unused"/"stage"),
            "journal":str(self.unknown_journal),
            "anchor":str(anchorfile)
        }
        self.registry_path=self.root/"tasks.json"
        self.registry_path.write_text(json.dumps({
            "schema":TASKS_SCHEMA,"tasks":[first,second]},sort_keys=True)+"\n")
        self.logs=[]
        self.diag=Diagnostics(emit=self.logs.append,verbosity="info",heartbeat_ms=100)
        self.server=create_server(self.root,self.registry_path,self.foundry,
                                  self.control,self.token,self.diag)
        self.thread=threading.Thread(target=self.server.serve_forever,
                                     kwargs={"poll_interval":0.05},daemon=True)
        self.thread.start()
        self.rows={t["id"]:t for t in (first,second)}
        self.addCleanup(self.shutdown)

    def shutdown(self):
        if self.server:
            self.server.close_owned()
            self.thread.join(timeout=3)
            self.server=None

    def request(self,path,method="GET",token=None,body=None):
        conn=UnixConnection(self.root/"btse-r70.sock")
        headers={"Authorization":"Bearer "+(token if token is not None else self.token)}
        if body is not None:headers["Content-Type"]="application/json"
        try:
            conn.request(method,path,body=body,headers=headers)
            response=conn.getresponse()
            raw=response.read(32769)
            return response.status,json.loads(raw),dict(response.getheaders())
        finally:
            conn.close()

    def test_actual_complete_and_unknown_two_task_http_json_and_go_parity(self):
        full,completed,headers=self.request("/v1/tasks/complete/status")
        self.assertEqual(full,200)
        self.assertEqual(completed["task_state"],"VERIFIED")
        self.assertEqual(completed["task_verified_bytes"],2_107_384)
        self.assertEqual(completed["task_digest"],
                         "96cbb5fd8b5f41ef241030923772c963b356c37e16cee41dc01f3de891d15caf")
        self.assertEqual(completed["history_view"],"HISTORICAL_ONLY")
        self.assertFalse(completed["native_admission"])
        self.assertFalse(completed["retry_authorized"])
        self.assertEqual(headers["Cache-Control"],"no-store")
        self.assertEqual(headers["X-BTSE-Scope"],"HOSTED_GENERATED_ONLY_NOT_NATIVE")
        status,unknown,_=self.request("/v1/tasks/unknown/status")
        self.assertEqual(status,200)
        self.assertEqual(unknown["task_state"],"UNKNOWN")
        self.assertEqual(unknown["task_attempt"],1)
        self.assertEqual(unknown["last_retained_arrival"],6)
        self.assertNotEqual(unknown["spans"][2]["heartbeat_freshness"],"RECENT")
        status,inventory,_=self.request("/v1/tasks")
        self.assertEqual(status,200)
        self.assertEqual(inventory["task_ids"],["complete","unknown"])
        self.assertEqual(inventory["classification"],"INVENTORY_ONLY_NOT_STATE")
        status,health,_=self.request("/healthz")
        self.assertEqual(status,200)
        self.assertEqual(health["worker_liveness"],"UNKNOWN")
        self.assertFalse(health["native_admission"])
        # Exact same canonical R68 snapshot as CLI/automation; no second state machine.
        for key,reported in (("complete",completed),("unknown",unknown)):
            t=self.rows[key]
            cli=snapshot(self.control,Path(t["state"]),Path(t["manifest"]),
                         Path(t["stage"]),Path(t["journal"]),Path(t["anchor"]),
                         self.foundry,t["work"],t["attempt_label"],t["request"],t["epoch"])
            self.assertEqual(cli,reported)
        evidence=os.getenv("BTSE_R70_EVIDENCE_DIR")
        if evidence:
            dst=Path(evidence);dst.mkdir(exist_ok=True,parents=True)
            receipts={
                "schema":"btse-r70-two-task-actual-hosted-receipt/v1",
                "classification":"READONLY_TWO_TASK_GO_FOUNDRY_UNIX_NOT_NATIVE",
                "task_ids":inventory["task_ids"],
                "states":{k:v["task_state"] for k,v in (("complete",completed),("unknown",unknown))},
                "completed_bytes":completed["task_verified_bytes"],
                "completed_digest":completed["task_digest"],
                "unknown_original_attempt":unknown["task_attempt"],
                "unknown_event_count":unknown["last_retained_arrival"],
                "non_atomic_two_snapshots":True,
                "native_admission":False,"hlib_grant_proven":False,
                "worker_liveness_verified":False,"production_ready":False,
            }
            (dst/"two-task.json").write_text(json.dumps(receipts,indent=2,sort_keys=True)+"\n")

    def test_unauthorized_requests_do_not_disclose_inventory_or_contents(self):
        for token in ("bad-token",self.token+"x",""):
            with self.subTest(token=token):
                status,doc,_=self.request("/v1/tasks",token=token)
                self.assertEqual(status,401)
                self.assertEqual(doc,{"error":"UNAUTHORIZED"})
                self.assertNotIn("complete",str(doc))
        for method in ("POST","PUT","PATCH","DELETE"):
            status,doc,_=self.request("/v1/tasks/complete/status",method=method)
            self.assertEqual(status,405)
            self.assertEqual(doc,{"error":"READ_ONLY"})
        status,doc,_=self.request("/v1/tasks/complete/status?force=retry")
        self.assertEqual(status,404)
        self.assertEqual(doc,{"error":"NOT_FOUND"})
        self.assertEqual(self.request("/v1/tasks/complete/status")[1]["task_state"],"VERIFIED")

    def test_concurrent_readers_both_tasks_without_state_mutation(self):
        before={str(p):p.read_bytes() for p in (
            self.complete/"state"/"tasks.json",self.unknown/"state"/"tasks.json",
            self.complete/"foundry-events.jsonl",self.unknown_journal)}
        paths=["/v1/tasks/complete/status","/v1/tasks/unknown/status"]*4
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes=list(pool.map(self.unknown_request,paths))
        self.assertTrue(all(status==200 for status,_,_ in outcomes))
        self.assertEqual({doc["task_state"] for _,doc,_ in outcomes},{"VERIFIED","UNKNOWN"})
        after={str(Path(p)):Path(p).read_bytes() for p in before}
        self.assertEqual(before,after)

    def test_idle_heartbeat_only_proves_server_observer_not_worker(self):
        time.sleep(0.28)
        docs=[json.loads(line) for line in self.logs]
        pulses=[e for e in docs if e["code"]=="SERVER_OBSERVER_ALIVE"]
        self.assertGreaterEqual(len(pulses),2)
        self.assertTrue(all(p["worker_liveness"]=="UNKNOWN" and
                            p["native_authority"] is False for p in pulses))
        self.assertEqual(self.request("/healthz")[1]["worker_liveness"],"UNKNOWN")

    def test_tampered_anchor_and_foreign_work_report_409_not_success(self):
        t=self.rows["unknown"]
        p=Path(t["anchor"])
        original=p.read_bytes()
        doc=json.loads(original)
        doc["tail_sha256"]="f"*64
        p.write_text(json.dumps(doc))
        status,response,_=self.request("/v1/tasks/unknown/status")
        self.assertEqual(status,409)
        self.assertEqual(response,{"error":"STATUS_RECONCILIATION_REQUIRED"})
        p.write_bytes(original)
        self.assertEqual(self.request("/v1/tasks/unknown/status")[0],200)

    def test_owned_socket_invariant_and_graceful_retirement(self):
        st=(self.root/"btse-r70.sock").lstat()
        self.assertEqual(st.st_mode&0o077,0)
        self.assertTrue(stat.S_ISSOCK(st.st_mode))
        with self.assertRaisesRegex(Refused,"SOCKET_ALREADY_PRESENT"):
            create_server(self.root,self.registry_path,self.foundry,self.control,
                          self.token,self.diag)
        inode=st.st_ino
        self.shutdown()
        self.assertFalse((self.root/"btse-r70.sock").exists())
        self.assertIn("OBSERVER_STOP"," ".join(self.logs))
        self.assertTrue(all(p.exists() for p in (
            self.complete/"state"/"tasks.json",self.unknown/"state"/"tasks.json")))
        self.assertEqual(inode,st.st_ino)


if __name__=="__main__":
    unittest.main(verbosity=2)
