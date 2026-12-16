import json
import os
import signal
import subprocess
import sys
from rdte.r76.test_service import Fixtures
from rdte.r75.custody import proc_occurrence, owner_lease
from rdte.r81.restart import PROOF, SOCK

class Harness(Fixtures):
    def launch(self):
        self.log=self.out/"supervision.jsonl"
        with self.log.open("w") as stream:
            self.sup=subprocess.Popen([sys.executable,"-m","rdte.r84.supervisor",
                "--root",str(self.root),"--source",self.source,"--control",str(self.control),
                "--foundry",str(self.foundry),"--verbosity","error"],stdout=stream,
                env=dict(os.environ,BTSE_R76_LOCAL_TOKEN=self.token))
        self.addCleanup(self.cleanup)

    def cleanup(self):
        if self.sup.poll() is None:
            self.sup.terminate()
            self.sup.wait(timeout=85)

    def events(self):
        return [json.loads(x) for x in self.log.read_text().splitlines(keepends=True) if x.endswith("\n")]

    def ready(self,generation):
        def probe():
            self.assertIsNone(self.sup.poll(),self.log.read_text())
            try:
                record=json.loads((self.root/PROOF).read_bytes())
                children=[e["pid"] for e in self.events() if e["event"]=="spawn"]
                if len(children)!=generation or record["pid"]!=children[-1]:
                    return False
                code,health=self.call("GET","/healthz")
                return record if code==200 and not health["active"] else False
            except (OSError,ValueError):
                return False
        return self.wait(probe,15)

    def interrupt(self,generation):
        d=self.ready(generation)
        fd=os.pidfd_open(d["pid"])
        try:
            occ=proc_occurrence(d["pid"])
            self.assertEqual((occ["parent"],occ["start_ticks"]),(self.sup.pid,d["ticks"]))
            signal.pidfd_send_signal(fd,signal.SIGKILL)
        finally:
            os.close(fd)

    def terminal(self,code,reason,count):
        self.assertEqual(self.sup.wait(timeout=20),code)
        events=self.events()
        self.assertEqual(events[-1]["event"],reason)
        self.assertEqual([e["generation"] for e in events if e["event"]=="spawn"],list(range(1,count+1)))
        self.assertFalse(any(e["task_retry_authorized"] for e in events))
        with owner_lease(self.root):
            pass

class Continuity(Harness):
    def test_terminal_work_survives_restart(self):
        self.launch()
        self.ready(1)
        a,b="job-0001","job-0002"
        self.assertEqual(self.admit(a)[0],201)
        first=self.wait(lambda:self.completed(a))
        journal=self.root/a/"foundry.jsonl"
        raw=journal.read_bytes()
        self.wait(lambda:any(x["event"]=="heartbeat" for x in self.events()),5)
        self.interrupt(1)
        self.ready(2)
        self.assertEqual(self.admit(a)[0],200)
        self.assertEqual(self.completed(a)["attempt"],first["attempt"])
        self.assertEqual(self.admit(b)[0],201)
        self.wait(lambda:self.completed(b))
        self.ready(2)
        self.sup.terminate()
        self.terminal(0,"stopped",2)
        self.assertEqual(journal.read_bytes(),raw)
        self.assertFalse(os.path.lexists(self.root/SOCK) or os.path.lexists(self.root/PROOF))
        self.retain([a,b])
        for name in (a,b):
            (self.out/(name+"-tasks.json")).write_bytes((self.root/name/"state"/"tasks.json").read_bytes())

class Budget(Harness):
    def test_three_deaths_stop(self):
        self.launch()
        for generation in range(1,4):
            self.interrupt(generation)
        self.terminal(3,"budget_exhausted",3)
        self.assertEqual([e["delay_ms"] for e in self.events() if e["event"]=="restart_pending"],[250,500])
        self.assertTrue((self.root/SOCK).is_socket() and (self.root/PROOF).is_file())

class Refusal(Harness):
    def test_missing_proof_stops_replacement(self):
        self.launch()
        self.ready(1)
        path=self.root/SOCK
        before=path.lstat()
        self.interrupt(1)
        (self.root/PROOF).rename(self.root/"saved")
        self.terminal(2,"reconciliation_required",2)
        self.assertTrue(os.path.samestat(before,path.lstat()))
        self.assertFalse((self.root/PROOF).exists())
        self.assertFalse(list(self.root.glob("job-*")))
