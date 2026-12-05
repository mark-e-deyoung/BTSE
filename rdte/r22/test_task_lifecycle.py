"""Durable asynchronous acquisition lifecycle reference, generated fixtures only."""
import concurrent.futures, hashlib, json, os, sqlite3, subprocess, sys, tempfile, threading, unittest
from contextlib import contextmanager
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"selective"))
from test_selective import P,pieces_for

def emit(**v):print("R22_TASK "+json.dumps(v,sort_keys=True),flush=True)
class Queue:
    def __init__(self,path):
        self.path=path
        with self.tx() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS authority(scope TEXT PRIMARY KEY,epoch INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS job(
              scope TEXT NOT NULL,request_id TEXT NOT NULL,epoch INTEGER NOT NULL,spec TEXT NOT NULL,
              planned INTEGER NOT NULL,state TEXT NOT NULL,attempt INTEGER NOT NULL DEFAULT 0,
              progress INTEGER NOT NULL DEFAULT 0,digest TEXT,
              PRIMARY KEY(scope,request_id));
            """)
    @contextmanager
    def tx(self):
        db=sqlite3.connect(self.path,timeout=5,isolation_level=None)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        try:
            yield db
            if db.in_transaction:db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:db.execute("ROLLBACK")
            raise
        finally:db.close()
    def grant(self,scope,epoch):
        with self.tx() as db:
            old=db.execute("SELECT epoch FROM authority WHERE scope=?",(scope,)).fetchone()
            if old and epoch<=old[0]:raise ValueError("epoch must increase")
            db.execute("INSERT INTO authority VALUES(?,?) ON CONFLICT(scope) DO UPDATE SET epoch=excluded.epoch",(scope,epoch))
            db.execute("UPDATE job SET state='REVOKED' WHERE scope=? AND epoch<>? AND state IN ('QUEUED','RUNNING')",(scope,epoch))
    def check(self,db,scope,epoch):
        if db.execute("SELECT epoch FROM authority WHERE scope=?",(scope,)).fetchone()!=(epoch,):
            raise PermissionError("STALE_EPOCH")
    def submit(self,scope,key,epoch,offset,length,cap):
        if not key or len(key)>64 or length<=0 or length>4096:raise ValueError("bad request")
        # Fixed generated 132 KiB layout; no arbitrary target or file identity.
        _,closure=pieces_for([(0,offset,length)],[135168],cap=cap)
        spec=json.dumps([offset,length,cap],separators=(",",":"))
        with self.tx() as db:
            self.check(db,scope,epoch)
            old=db.execute("SELECT epoch,spec,state FROM job WHERE scope=? AND request_id=?",(scope,key)).fetchone()
            if old:
                if old[:2]!=(epoch,spec):raise ValueError("IDEMPOTENCY_CONFLICT")
                return old[2]
            db.execute("INSERT INTO job(scope,request_id,epoch,spec,planned,state) VALUES(?,?,?,?,?,'QUEUED')",(scope,key,epoch,spec,closure))
            return "QUEUED"
    def status(self,scope,key,epoch):
        with self.tx() as db:
            self.check(db,scope,epoch)
            row=db.execute("SELECT state,attempt,progress,planned,digest FROM job WHERE scope=? AND request_id=? AND epoch=?",(scope,key,epoch)).fetchone()
            if not row:raise LookupError("NOT_FOUND")
            return row
    def claim(self,scope,key,epoch):
        with self.tx() as db:
            self.check(db,scope,epoch)
            n=db.execute("UPDATE job SET state='RUNNING',attempt=attempt+1 WHERE scope=? AND request_id=? AND epoch=? AND state='QUEUED'",(scope,key,epoch)).rowcount
            if not n:return None
            return db.execute("SELECT attempt FROM job WHERE scope=? AND request_id=?",(scope,key)).fetchone()[0]
    def progress(self,scope,key,epoch,attempt,n):
        with self.tx() as db:
            self.check(db,scope,epoch)
            return db.execute("UPDATE job SET progress=? WHERE scope=? AND request_id=? AND epoch=? AND attempt=? AND state='RUNNING' AND progress<=? AND planned>=?",
                      (n,scope,key,epoch,attempt,n,n)).rowcount==1
    def finish(self,scope,key,epoch,attempt,data):
        digest=hashlib.sha256(data).hexdigest()
        with self.tx() as db:
            self.check(db,scope,epoch)
            row=db.execute("SELECT spec FROM job WHERE scope=? AND request_id=? AND epoch=? AND attempt=? AND state='RUNNING' AND progress=planned",(scope,key,epoch,attempt)).fetchone()
            if not row or len(data)!=json.loads(row[0])[1]:return False
            return db.execute("UPDATE job SET state='VERIFIED',digest=? WHERE scope=? AND request_id=? AND epoch=? AND attempt=? AND state='RUNNING'",(digest,scope,key,epoch,attempt)).rowcount==1
    def cancel(self,scope,key,epoch):
        with self.tx() as db:
            self.check(db,scope,epoch)
            return db.execute("UPDATE job SET state='CANCELLED' WHERE scope=? AND request_id=? AND epoch=? AND state IN ('QUEUED','RUNNING')",(scope,key,epoch)).rowcount==1
    def recover_exclusive(self):
        # Caller must prove exclusive worker ownership before invoking recovery.
        # An interrupted external operation is UNKNOWN, never auto-reissued.
        with self.tx() as db:return db.execute("UPDATE job SET state='UNKNOWN' WHERE state='RUNNING'").rowcount

class Lifecycle(unittest.TestCase):
    def test_concurrent_claim_cancel_revoke_recovery(self):
        with tempfile.TemporaryDirectory() as d:
            path=str(Path(d)/"queue.db")
            q=Queue(path);q.grant("a",1);q.grant("b",1)
            with self.assertRaises(ValueError):q.submit("a","bad",1,100,25,P-1)
            self.assertEqual(q.submit("a","one",1,100,25,P),"QUEUED")
            self.assertEqual(q.submit("a","one",1,100,25,P),"QUEUED")
            with self.assertRaises(ValueError):q.submit("a","one",1,101,25,P)
            with self.assertRaises(LookupError):q.status("b","one",1)
            gate=threading.Barrier(8)
            def claim():
                gate.wait();return q.claim("a","one",1)
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                results=[f.result() for f in [pool.submit(claim) for _ in range(8)]]
            self.assertEqual(results.count(1),1)
            self.assertEqual(results.count(None),7)
            self.assertFalse(q.progress("a","one",1,2,P))
            self.assertFalse(q.progress("a","one",1,1,P+1))
            self.assertTrue(q.progress("a","one",1,1,100))
            self.assertFalse(q.progress("a","one",1,1,99))
            self.assertFalse(q.finish("a","one",1,1,b"x"*25))
            self.assertTrue(q.progress("a","one",1,1,P))
            self.assertTrue(q.cancel("a","one",1))
            self.assertFalse(q.finish("a","one",1,1,b"x"*25))
            self.assertEqual(q.status("a","one",1)[0],"CANCELLED")
            self.assertEqual(q.submit("a","one",1,100,25,P),"CANCELLED")
            q.submit("a","two",1,100,25,P);at=q.claim("a","two",1)
            self.assertTrue(q.progress("a","two",1,at,P));self.assertTrue(q.finish("a","two",1,at,b"x"*25))
            self.assertFalse(q.cancel("a","two",1))
            self.assertEqual(q.status("a","two",1)[4],hashlib.sha256(b"x"*25).hexdigest())
            q.submit("a","revoked",1,100,25,P);q.claim("a","revoked",1)
            q.grant("a",2)
            with self.assertRaises(PermissionError):q.finish("a","revoked",1,1,b"x"*25)
            with self.assertRaises(PermissionError):q.status("a","two",1)
            q.submit("a","crash",2,100,25,P)
            p=subprocess.run([sys.executable,__file__,"crash",path],check=False)
            self.assertEqual(p.returncode,23)
            q=Queue(path)
            self.assertEqual(q.status("a","crash",2)[0],"RUNNING")
            self.assertEqual(q.recover_exclusive(),1)
            self.assertEqual(q.status("a","crash",2)[0],"UNKNOWN")
            self.assertIsNone(q.claim("a","crash",2))
            self.assertEqual(q.submit("a","crash",2,100,25,P),"UNKNOWN")
            self.assertFalse(q.finish("a","crash",2,1,b"x"*25))
            emit(claimers=8,claims=1,stale_attempt_denied=True,budget_denied=True,
                 monotonic_progress=True,late_cancel_completion_denied=True,success_terminal=True,
                 revocation_denied=True,crashed_worker="UNKNOWN",automatic_replays=0,
                 exact_replay=True,scope_isolation=True)
if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="crash":
        q=Queue(sys.argv[2])
        if q.claim("a","crash",2)!=1:sys.exit(1)
        os._exit(23)
    unittest.main()
