"""Real Unix service, generated-only workload and durable lifecycle qualification."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from rdte.r75.custody import owner_lease
from rdte.r76.service import Owner, MAX_TASKS

class Unix(http.client.HTTPConnection):
    def __init__(self,path):
        super().__init__("localhost",timeout=8)
        self.path=path
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.path))

class Fixtures(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="btse-r76-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.control=Path(os.environ["BTSE_R76_CONTROL"])
        self.foundry=Path(os.environ["BTSE_R76_FOUNDRY"])
        self.source=os.environ["BTSE_R76_SOURCE"]
        self.out=Path(os.environ["BTSE_R76_EVIDENCE_DIR"])
        self.token=secrets.token_hex(32)
        self.process=None
        self.addCleanup(self.stop)
    def start(self):
        self.process=subprocess.Popen([sys.executable,"-m","rdte.r76.service",
            "--root",str(self.root),"--control",str(self.control),"--foundry",str(self.foundry),
            "--source",self.source,"--verbosity","error"],stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,env=dict(os.environ,BTSE_R76_LOCAL_TOKEN=self.token))
        until=time.monotonic()+12
        while time.monotonic()<until:
            if self.process.poll() is not None:self.fail("service exited before readiness")
            try:
                code,doc=self.call("GET","/healthz")
                if code==200:return doc
            except OSError:pass
            time.sleep(.05)
        self.fail("service readiness deadline")
    def stop(self):
        if self.process is None:return
        p=self.process
        self.process=None
        if p.poll() is None:p.send_signal(signal.SIGTERM)
        try:p.wait(timeout=80)
        except subprocess.TimeoutExpired:
            p.kill();p.wait(timeout=5);self.fail("service retirement deadline")
        self.assertEqual(p.returncode,0)
        self.assertFalse((self.root/"btse-r76.sock").exists())
    def call(self,method,path,auth=True,body=None):
        c=Unix(self.root/"btse-r76.sock")
        try:
            c.request(method,path,body=body,headers={"Authorization":"Bearer "+(self.token if auth else "wrong")})
            response=c.getresponse()
            return response.status,json.loads(response.read())
        finally:c.close()
    def admit(self,name):
        return self.call("PUT","/v1/tasks/"+name)
    def wait(self,predicate,timeout=75):
        until=time.monotonic()+timeout
        while time.monotonic()<until:
            result=predicate()
            if result:return result
            time.sleep(.1)
        self.fail("condition deadline")
    def completed(self,name):
        code,s=self.call("GET","/v1/tasks/"+name+"/status")
        if code==200 and s["state"]=="VERIFIED" and s["history"]=="HISTORICAL_ONLY":
            self.assertEqual(s["verified_bytes"],2107384)
            self.assertEqual(s["digest"],"96cbb5fd8b5f41ef241030923772c963b356c37e16cee41dc01f3de891d15caf")
            self.assertFalse(s["native_admission"] or s["retry_authorized"])
            return s
    def retain(self,names):
        for name in names:
            for n in ("manifest.json","enrollment.json","admission-receipt.json","foundry.jsonl","anchor.json","worker-binding.json"):
                p=self.root/name/n
                if p.is_file():
                    self.assertLessEqual(p.stat().st_size,1024*1024)
                    (self.out/(name+"-"+n)).write_bytes(p.read_bytes())

class Routine(Fixtures):
    def test_arrival_during_execution_backlog_restart_and_no_reexecution(self):
        names=["job-%04d"%i for i in range(1,6)]
        self.start()
        self.assertEqual(self.admit(names[0])[0],201)
        self.assertEqual(self.admit(names[1])[0],201)
        def two_running():
            code,h=self.call("GET","/healthz")
            if code!=200 or h["active"]!=2:return False
            a=self.call("GET","/v1/tasks/"+names[0]+"/status")
            b=self.call("GET","/v1/tasks/"+names[1]+"/status")
            return h if a[0]==b[0]==200 and a[1]["state"]==b[1]["state"]=="RUNNING" else False
        before=self.wait(two_running,timeout=20)
        self.assertEqual(self.admit(names[2])[0],201)
        self.assertEqual(self.admit(names[3])[0],201)
        code,queued=self.call("GET","/v1/tasks/"+names[3]+"/status")
        self.assertEqual(code,200)
        self.assertEqual(queued["state"],"QUEUED")
        self.assertEqual(self.admit(names[3])[0],200)
        states={name:self.wait(lambda n=name:self.completed(n)) for name in names[:4]}
        self.wait(lambda:self.call("GET","/healthz")[1]["active"]==0)
        after=self.call("GET","/healthz")[1]
        self.assertEqual(after["max_observed"],2)
        self.assertEqual(after["reconciliation_required"],[])
        original={n:hashlib.sha256((self.root/n/"foundry.jsonl").read_bytes()).hexdigest() for n in names[:4]}
        self.stop()
        self.start()
        for n in names[:4]:
            code,row=self.admit(n)
            self.assertEqual(code,200)
            self.assertEqual(row["state"],"VERIFIED")
        self.assertEqual(self.admit(names[4])[0],201)
        states[names[4]]=self.wait(lambda:self.completed(names[4]))
        self.wait(lambda:self.call("GET","/healthz")[1]["active"]==0)
        self.assertEqual(original,{n:hashlib.sha256((self.root/n/"foundry.jsonl").read_bytes()).hexdigest() for n in names[:4]})
        self.stop()
        self.retain(names)
        report={"classification":"HOSTED_LONG_LIVED_DYNAMIC_WORKLOAD_NOT_NATIVE",
            "source":self.source,"states":states,"arrival_while_two_running":before,
            "queued_backlog_observed":True,"duplicate_idempotent":True,"service_restarted":True,
            "no_reexecution":True,"max_parallel_observed":after["max_observed"],
            "total_verified_bytes":sum(x["verified_bytes"] for x in states.values()),
            "native_admission":False,"production_ready":False}
        (self.out/"routine.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")

class Guards(Fixtures):
    def test_bounded_inventory_and_duplicate_without_execution(self):
        with owner_lease(self.root) as fd:
            o=Owner(self.root,self.foundry,self.control,self.source,fd)
            try:
                for i in range(MAX_TASKS):
                    n="job-%04d"%i
                    self.assertEqual(o.admission(n)["state"],"QUEUED")
                self.assertEqual(o.health()["active"],0)
                with self.assertRaisesRegex(ValueError,"INVENTORY_BUDGET"):
                    o.admission("job-9999")
                self.assertTrue(o.admission("job-0000")["idempotent"])
                with self.assertRaisesRegex(ValueError,"TASK_ID_REFUSED"):
                    o.admission("../outside")
                self.assertEqual(len(o.inventory()),MAX_TASKS)
                self.assertFalse((self.root/"job-9999").exists())
            finally:o.close()
    def test_unauthorized_body_unknown_route_and_exclusive_owner(self):
        self.start()
        self.assertEqual(self.call("PUT","/v1/tasks/job-0001",auth=False)[0],401)
        self.assertEqual(self.call("PUT","/v1/tasks/job-0001",body=b"x")[0],400)
        self.assertEqual(self.call("PUT","/v1/tasks/../outside")[0],404)
        self.assertEqual(self.call("POST","/v1/tasks/job-0001")[0],405)
        with self.assertRaisesRegex(RuntimeError,"CONTROLLER_LEASE_BUSY"):
            with owner_lease(self.root):pass
        self.assertEqual(self.call("GET","/healthz")[1]["enrolled"],0)
        self.assertFalse((self.root/"job-0001").exists())
    def test_partial_queued_evidence_is_not_dispatched(self):
        with owner_lease(self.root) as fd:
            o=Owner(self.root,self.foundry,self.control,self.source,fd)
            try:
                o.admission("job-0001")
                (self.root/"job-0001"/"foundry.jsonl").write_bytes(b"partial")
                o.tick()
                self.assertEqual(o.health()["active"],0)
                self.assertEqual(o.health()["reconciliation_required"],["job-0001"])
                self.assertEqual(o.task_status("job-0001")["state"],"QUEUED")
            finally:o.close()

if __name__=="__main__":
    unittest.main(verbosity=2)
