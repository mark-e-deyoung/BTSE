#!/usr/bin/env python3
"""Falsify epoch-reset conflict bypass; retain identity evidence separately."""
import base64
import collections
import concurrent.futures
import json
from pathlib import Path
import tempfile
import threading
from fcde_r2_screen import Journal, Rejected, canonical, sha, need, confined, emit

class FencedJournal(Journal):
    def __init__(self,path):
        super().__init__(path)
        with self.db:
            self.db.execute("""CREATE TABLE IF NOT EXISTS binding_witness(
              tenant TEXT, namespace TEXT, scope TEXT, native TEXT, first_digest TEXT,
              quarantined INTEGER NOT NULL CHECK(quarantined IN (0,1)),
              PRIMARY KEY(tenant,namespace,scope,native))""")
    def binding(self,t,key):
        row=self.db.execute("SELECT quarantined FROM binding_witness WHERE tenant=? AND namespace=? AND scope=? AND native=?",(t,*key)).fetchone()
        if row and row[0]:return ("CONFLICT",None)
        return super().binding(t,key)
    def ingest(self,e):
        t=e["tenant"];source=e["source"];kind=e["kind"];key=self.key(e)
        data=canonical(e);d=sha(data)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            need(e["epoch"]==self.epoch(t),"STALE_EPOCH")
            old=self.db.execute("SELECT digest FROM events WHERE tenant=? AND id=?",(t,e["id"])).fetchone()
            if old:
                need(old[0]==d,"REPLAY_CONFLICT")
                self.db.commit()
                return "REPLAY"
            last=self.db.execute("SELECT max(seq) FROM events WHERE tenant=? AND epoch=? AND source=?",(t,e["epoch"],source)).fetchone()[0]
            need(last is None or e["seq"]>last,"OUT_OF_ORDER")
            need(e["expires"]>e["observed"],"INVALID_TTL")
            need(kind in ("bytes","claim","probe"),"UNSUPPORTED")
            if kind=="bytes":
                digest=sha(base64.b64decode(e["payload"],validate=True))
                need(digest==e["digest"],"DIGEST_MISMATCH")
                self.db.execute("""INSERT INTO binding_witness VALUES(?,?,?,?,?,0)
                    ON CONFLICT(tenant,namespace,scope,native) DO UPDATE SET
                    quarantined=CASE WHEN binding_witness.quarantined=1 OR binding_witness.first_digest<>excluded.first_digest THEN 1 ELSE 0 END""",(t,*key,digest))
            if kind=="probe":
                state,bound=self.binding(t,key)
                need(state=="VERIFIED" and bound==e["digest"],"UNVERIFIED_OR_CONFLICT")
                need(e["status"] in ("AVAILABLE","NOT_FOUND","TIMEOUT"),"INVALID_STATUS")
            self.db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?)",(t,e["id"],e["epoch"],source,e["seq"],data,d))
            self.db.commit()
            return "COMMITTED"
        except Exception:
            self.db.rollback()
            raise
    def revoke(self,t,expected):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            need(expected==self.epoch(t),"STALE_EPOCH")
            self.db.execute("INSERT INTO epochs VALUES(?,?) ON CONFLICT(tenant) DO UPDATE SET epoch=excluded.epoch",(t,expected+1))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise

A=b"generated A";B=b"generated B"
KEY=("synthetic","file","ambiguous")
CLEAN=("synthetic","file","clean")
LATER=("synthetic","file","later-conflict")
def ev(id,source,seq,epoch=1,k=KEY,payload=A,kind="bytes",tenant="A",**extra):
    r=dict(id=id,source=source,seq=seq,tenant=tenant,epoch=epoch,kind=kind,
           namespace=k[0],scope=k[1],native=k[2],observed=10,expires=20,digest=sha(payload))
    if kind=="bytes":r["payload"]=base64.b64encode(payload).decode()
    r.update(extra);return r
def setup(j):
    j.ingest(ev("one","s1",1))
    j.ingest(ev("two","s2",1,payload=B))
    assert j.binding("A",KEY)==("CONFLICT",None)
    j.revoke("A",1)
    j.ingest(ev("three","s1",1,epoch=2))
def main():
    confined()
    checks=[]
    def check(label,ok):
        assert ok,label
        checks.append(label)
    def denied(label,call,why):
        try:call()
        except Rejected as e:check(label,str(e)==why)
        else:raise AssertionError(label)
    with tempfile.TemporaryDirectory() as d:
        old=Journal(Path(d)/"old.db")
        setup(old)
        old.ingest(ev("p","probe",1,epoch=2,kind="probe",status="AVAILABLE"))
        check("original-counterexample-reproduced",old.permit("A",2,KEY,"probe",11,True))
        old.close()
        p=Path(d)/"new.db"
        j=FencedJournal(p)
        setup(j)
        check("conflict-persists-across-regrant",j.binding("A",KEY)==("CONFLICT",None))
        denied("new-probe-on-persistent-conflict",lambda:j.ingest(ev("p","probe",1,epoch=2,kind="probe",status="AVAILABLE")),"UNVERIFIED_OR_CONFLICT")
        check("regrant-cannot-authorize-conflicting-binding",not j.permit("A",2,KEY,"probe",11,True))
        check("old-epoch-cannot-authorize",not j.permit("A",1,KEY,"probe",11,True))
        denied("old-event-still-stale",lambda:j.ingest(ev("one","s1",1)),"STALE_EPOCH")
        check("failed-probe-rolled-back",j.db.execute("SELECT count(*) FROM events WHERE id='p'").fetchone()[0]==0)
        # Controlled fixture retention: remove old raw events, retain minimal binding witness.
        with j.db:j.db.execute("DELETE FROM events WHERE tenant='A' AND epoch=1")
        j.close()
        j=FencedJournal(p)
        check("quarantine-survives-retention-and-reopen",j.binding("A",KEY)==("CONFLICT",None))
        j.ingest(ev("clean","s1",2,epoch=2,k=CLEAN))
        j.ingest(ev("cleanp","probe",1,epoch=2,k=CLEAN,kind="probe",status="AVAILABLE"))
        check("unrelated-clean-binding-permitted",j.permit("A",2,CLEAN,"probe",11,True))
        check("clean-binding-no-implicit-permit",not j.permit("A",2,CLEAN,"probe",11,False))
        j.ingest(ev("other","s1",1,tenant="B"))
        check("cross-tenant-quarantine-not-leaked",j.binding("B",KEY)==("VERIFIED",sha(A)))
        j.ingest(ev("scoped","s1",3,epoch=2,k=("synthetic","manifest","ambiguous")))
        check("scope-isolation",j.binding("A",("synthetic","manifest","ambiguous"))==("VERIFIED",sha(A)))
        j.ingest(ev("first","s1",4,epoch=2,k=LATER))
        j.revoke("A",2)
        check("old-clean-evidence-not-current-authority",j.binding("A",CLEAN)==("UNKNOWN",None))
        j.ingest(ev("changed","s1",1,epoch=3,k=LATER,payload=B))
        check("cross-epoch-contradiction-quarantined",j.binding("A",LATER)==("CONFLICT",None))
        j.ingest(ev("newclean","s1",2,epoch=3,k=CLEAN))
        j.ingest(ev("newcleanp","probe",1,epoch=3,k=CLEAN,kind="probe",status="AVAILABLE"))
        check("clean-identity-revalidated",j.permit("A",3,CLEAN,"probe",11,True))
        j.close()
        # Two actual connections racing the same expected epoch; exactly one advances.
        barrier=threading.Barrier(2)
        def contender():
            x=FencedJournal(p)
            try:
                barrier.wait(timeout=5)
                try:x.revoke("A",3);return "COMMITTED"
                except Rejected as e:return str(e)
            finally:x.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(lambda _:contender(),range(2)))
        check("atomic-revoke-one-winner",collections.Counter(outcomes)=={"COMMITTED":1,"STALE_EPOCH":1})
        j=FencedJournal(p)
        check("exact-epoch-after-race",j.epoch("A")==4)
        check("persistent-quarantine-after-race",j.binding("A",KEY)==("CONFLICT",None))
        check("old-permit-denied-after-race",not j.permit("A",3,CLEAN,"probe",11,True))
        check("integrity",j.db.execute("PRAGMA integrity_check").fetchone()[0]=="ok")
        witnesses=j.db.execute("SELECT count(*) FROM binding_witness").fetchone()[0]
        j.close()
    emit("conflict-fence",dict(checks=checks,assertions=len(checks),witnesses=witnesses,
        race=outcomes,original_counterexample=True,
        limits="generated reference only, no migration of an existing journal, no authority to adjudicate conflicts, no production or HLIB integration, no atomic external acquisition, retention of digest witnesses is not erasure"))
    print("FCDE_R2_CONFLICT_FENCE_PASS",flush=True)
if __name__=="__main__":main()
