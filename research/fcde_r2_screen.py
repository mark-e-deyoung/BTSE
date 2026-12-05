#!/usr/bin/env python3
"""Generated-only FCDE R2 cache economics and durable binding falsification."""
import base64
import collections
import hashlib
import itertools
import json
import os
from pathlib import Path
import random
import sqlite3
import statistics
import subprocess
import sys
import tempfile

OUT=Path("fcde-r2-results")
def canonical(x): return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def emit(name,data):
    OUT.mkdir(exist_ok=True)
    (OUT/(name+".json")).write_bytes(canonical(data)+b"\n")
    print(name.upper(),json.dumps(data,ensure_ascii=False,sort_keys=True),flush=True)
def confined():
    assert {x["ifname"] for x in json.loads(subprocess.check_output(["ip","-j","link","show"]))}=={"lo"}
    assert not json.loads(subprocess.check_output(["ip","-j","route","show"]))
    assert not json.loads(subprocess.check_output(["ip","-j","-6","route","show","default"]))

# Query workload is generated, not inferred from user or public provider logs.
N=30
S=5
E=5
REQ=128
def fixture(seed,overlap,drift):
    r=random.Random(seed)
    topology={}
    payload={}
    for t in range(N):
        shared=set(r.sample(range(10),overlap//10))
        for j in range(10):
            topology[t,j]=list(range(S)) if j in shared else [r.randrange(S)]
            payload[t,j]="fixture "*r.randint(16,35)
    rev={(t,j):0 for t,j in topology}
    snapshots=[]
    for e in range(E):
        if e and drift:
            for t in range(N):
                for j in r.sample(range(10),drift//10): rev[t,j]+=1
        topics=[]
        for t in range(N):
            groups=[{} for _ in range(S)]
            for j in range(10):
                for s in topology[t,j]:
                    obj={"source":s,"topic":t,"id":f"{t}-{j}-v{rev[t,j]}","description":payload[t,j],"revision":rev[t,j]}
                    groups[s][obj["id"]]=len(canonical(obj))
            topics.append(groups)
        snapshots.append(topics)
    return snapshots
def ids(groups): return set().union(*(set(g) for g in groups))
def full(groups): return sum(sum(g.values()) for g in groups)
def delta(old,new):
    # Ideal coalesced, complete change feed. Explicit tombstones and additions.
    bytes_=0
    for s,(a,b) in enumerate(zip(old,new)):
        for k in a.keys()-b.keys():bytes_+=len(canonical({"source":s,"id":k,"deleted":True}))
        for k in b.keys()-a.keys():bytes_+=b[k]
    return bytes_
def measure(snapshots,queries,mode):
    cache={}
    cost=initial=sync=online=stale=hits=shown=truth=0
    for e,qs in enumerate(queries):
        now=snapshots[e]
        if mode in ("snapshot","eager") and (e==0 or mode=="eager"):
            b=REQ*S
            for t,groups in enumerate(now):
                b+=full(groups) if t not in cache else delta(cache[t],groups)
                cache[t]=groups
            if e==0:initial+=b
            else:sync+=b
            cost+=b
        for t in qs:
            target=now[t]; expected=ids(target); truth+=len(expected)
            if mode=="live":
                b=REQ*S+full(target)
                returned=ids(target)
                online+=b;cost+=b
            elif mode=="lazy":
                b=REQ*S+(full(target) if t not in cache else delta(cache[t],target))
                cache[t]=target
                online+=b;cost+=b
                returned=ids(cache[t])
            else:returned=ids(cache[t])
            hits+=len(returned&expected);shown+=len(returned);stale+=len(returned-expected)
            if mode in ("live","lazy","eager"):assert returned==expected
    assert cost==initial+sync+online
    return dict(recall=hits/truth,precision=hits/max(1,shown),bytes=cost,
                initial=initial,sync=sync,online=online,stale=stale,hits=hits,
                bytes_per_hit=cost/hits)
def economics():
    modes=("live","snapshot","eager","lazy")
    rows=[]
    for seed,overlap,drift,volume in itertools.product(range(101,106),(20,80),(0,20),(30,300,3000)):
        snapshots=fixture(seed,overlap,drift)
        r=random.Random(seed*1000+volume)
        # 6 high-demand topics, two per language stratum, receive weight 8.
        weights=[8 if t%10<2 else 1 for t in range(N)]
        qs=[r.choices(range(N),weights=weights,k=volume//E) for _ in range(E)]
        order=list(modes);r.shuffle(order)
        for mode in order:
            rows.append(dict(seed=seed,overlap=overlap,drift=drift,volume=volume,mode=mode,**measure(snapshots,qs,mode)))
    assert len(rows)==240
    strata={}
    for volume,drift in itertools.product((30,300,3000),(0,20)):
        c=[x for x in rows if x["volume"]==volume and x["drift"]==drift]
        summary={}
        for m in modes:
            a=[x for x in c if x["mode"]==m]
            paired=[x["bytes"]/next(y["bytes"] for y in c if y["mode"]=="live" and all(x[k]==y[k] for k in ("seed","overlap","drift","volume"))) for x in a]
            summary[m]=dict(bytes_per_query=statistics.mean(x["bytes"]/volume for x in a),
                            mean_cost_ratio=statistics.mean(paired),min_ratio=min(paired),max_ratio=max(paired),
                            recall=statistics.mean(x["recall"] for x in a),
                            precision=statistics.mean(x["precision"] for x in a),
                            stale_per_query=statistics.mean(x["stale"]/volume for x in a))
        strata[f"{volume}/{drift}"]=summary
    OUT.mkdir(exist_ok=True)
    (OUT/"economics-cells.json").write_bytes(canonical(rows)+b"\n")
    emit("economics",dict(arms=240,paired_seeds=5,query_episodes=sum(x["volume"] for x in rows),
                         epochs=E,request_overhead_per_source=REQ,strata=strata,
                         limits="modeled full records and ideal coalesced deltas, no faults, latency, disk or real provider behavior"))
    print("FCDE_R2_ECONOMICS_PASS",flush=True)

class Rejected(Exception):pass
def need(test,why):
    if not test:raise Rejected(why)
class Journal:
    def __init__(self,path):
        self.db=sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS epochs(tenant TEXT PRIMARY KEY,epoch INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS events(tenant TEXT,id TEXT,epoch INTEGER,source TEXT,seq INTEGER,
          body BLOB,digest TEXT,PRIMARY KEY(tenant,id),UNIQUE(tenant,epoch,source,seq));
        """)
        self.db.commit()
    def epoch(self,t):
        x=self.db.execute("SELECT epoch FROM epochs WHERE tenant=?",(t,)).fetchone()
        return x[0] if x else 1
    def rows(self,t):
        return [json.loads(x[0]) for x in self.db.execute("SELECT body FROM events WHERE tenant=? AND epoch=? ORDER BY source,seq",(t,self.epoch(t)))]
    def key(self,e):return (e["namespace"],e["scope"],e["native"])
    def binding(self,t,key):
        rows=[e for e in self.rows(t) if self.key(e)==key and e["kind"]=="bytes"]
        digests={sha(base64.b64decode(e["payload"],validate=True)) for e in rows}
        if len(digests)>1:return ("CONFLICT",None)
        if len(digests)==1:return ("VERIFIED",next(iter(digests)))
        return ("UNVERIFIED" if any(self.key(e)==key for e in self.rows(t)) else "UNKNOWN",None)
    def ingest(self,e):
        t=e["tenant"];source=e["source"];kind=e["kind"]
        need(e["epoch"]==self.epoch(t),"STALE_EPOCH")
        data=canonical(e);d=sha(data)
        with self.db:
            old=self.db.execute("SELECT digest FROM events WHERE tenant=? AND id=?",(t,e["id"])).fetchone()
            if old:
                need(old[0]==d,"REPLAY_CONFLICT")
                return "REPLAY"
            last=self.db.execute("SELECT max(seq) FROM events WHERE tenant=? AND epoch=? AND source=?",(t,e["epoch"],source)).fetchone()[0]
            need(last is None or e["seq"]>last,"OUT_OF_ORDER")
            need(e["expires"]>e["observed"],"INVALID_TTL")
            need(kind in ("bytes","claim","probe"),"UNSUPPORTED")
            if kind=="bytes":
                need(sha(base64.b64decode(e["payload"],validate=True))==e["digest"],"DIGEST_MISMATCH")
            if kind=="probe":
                state,bound=self.binding(t,self.key(e))
                need(state=="VERIFIED" and bound==e["digest"],"UNVERIFIED_OR_CONFLICT")
                need(e["status"] in ("AVAILABLE","NOT_FOUND","TIMEOUT"),"INVALID_STATUS")
            self.db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?)",(t,e["id"],e["epoch"],source,e["seq"],data,d))
        return "COMMITTED"
    def availability(self,t,key,source,now):
        state,bound=self.binding(t,key)
        if state!="VERIFIED":return state
        candidates=[e for e in self.rows(t) if self.key(e)==key and e["kind"]=="probe" and e["source"]==source and e["digest"]==bound]
        if not candidates:return "UNKNOWN"
        last=max(candidates,key=lambda x:x["seq"])
        if not last["observed"]<=now<last["expires"]:return "UNKNOWN"
        return "UNKNOWN" if last["status"]=="TIMEOUT" else last["status"]
    def permit(self,t,epoch,key,source,now,explicit):
        return explicit and epoch==self.epoch(t) and self.availability(t,key,source,now)=="AVAILABLE"
    def revoke(self,t,expected):
        need(expected==self.epoch(t),"STALE_EPOCH")
        with self.db:self.db.execute("INSERT INTO epochs VALUES(?,?) ON CONFLICT(tenant) DO UPDATE SET epoch=excluded.epoch",(t,expected+1))
    def close(self):self.db.close()
def identity():
    a=b"fixture A";b=b"fixture B"
    key=("synthetic-native","file","example-object")
    tests=[]
    def check(label,condition):
        assert condition,label
        tests.append(label)
    def denied(label,call,why):
        try:call()
        except Rejected as e:check(label,str(e)==why)
        else:raise AssertionError(label)
    def event(id,source,seq,kind="bytes",tenant="A",epoch=1,k=key,payload=a,**extra):
        e=dict(id=id,source=source,seq=seq,tenant=tenant,epoch=epoch,kind=kind,
               namespace=k[0],scope=k[1],native=k[2],observed=10,expires=20,digest=sha(payload))
        if kind=="bytes":e["payload"]=base64.b64encode(payload).decode()
        e.update(extra);return e
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"journal.db"
        j=Journal(path)
        first=event("a1","publisher",1)
        check("byte-evidence-committed",j.ingest(first)=="COMMITTED")
        check("binding-verified",j.binding("A",key)==("VERIFIED",sha(a)))
        check("fresh-observation-not-availability",j.availability("A",key,"publisher",11)=="UNKNOWN")
        check("exact-replay",j.ingest(first)=="REPLAY")
        denied("changed-replay",lambda:j.ingest(dict(first,expires=30)),"REPLAY_CONFLICT")
        denied("older-sequence",lambda:j.ingest(event("a0","publisher",0)),"OUT_OF_ORDER")
        denied("forged-digest",lambda:j.ingest(event("f","bad",1,digest=sha(b))),"DIGEST_MISMATCH")
        claimkey=("synthetic-native","file","claim-only")
        j.ingest(event("claim","claimant",1,kind="claim",k=claimkey))
        check("claim-unverified",j.binding("A",claimkey)==("UNVERIFIED",None))
        denied("claim-not-probe-authority",lambda:j.ingest(event("p0","probe",1,kind="probe",k=claimkey,status="AVAILABLE")),"UNVERIFIED_OR_CONFLICT")
        j.ingest(event("p1","probe",1,kind="probe",status="AVAILABLE"))
        check("fresh-source-specific-availability",j.availability("A",key,"probe",11)=="AVAILABLE")
        check("no-cross-source-inference",j.availability("A",key,"publisher",11)=="UNKNOWN")
        check("expiry-is-unknown",j.availability("A",key,"probe",20)=="UNKNOWN")
        check("explicit-permit",j.permit("A",1,key,"probe",11,True))
        check("no-implicit-permit",not j.permit("A",1,key,"probe",11,False))
        j.ingest(event("p2","probe",2,kind="probe",status="TIMEOUT",observed=12,expires=25))
        check("timeout-unknown",j.availability("A",key,"probe",13)=="UNKNOWN")
        j.ingest(event("p3","probe",3,kind="probe",status="NOT_FOUND",observed=13,expires=25))
        check("negative-source-not-global",j.availability("A",key,"probe",14)=="NOT_FOUND" and j.availability("A",key,"other",14)=="UNKNOWN")
        j.ingest(event("p4","probe",4,kind="probe",status="AVAILABLE",observed=14,expires=25))
        j.ingest(event("collision","other-publisher",1,payload=b))
        check("conflict-quarantine",j.binding("A",key)==("CONFLICT",None))
        check("prior-probe-cannot-bypass-conflict",not j.permit("A",1,key,"probe",15,True))
        denied("new-probe-on-conflict",lambda:j.ingest(event("p5","probe",5,kind="probe",status="AVAILABLE")),"UNVERIFIED_OR_CONFLICT")
        manifest=(key[0],"manifest",key[2])
        j.ingest(event("manifest","publisher",2,k=manifest))
        check("scope-separation",j.binding("A",manifest)==("VERIFIED",sha(a)))
        j.ingest(event("tenant-b","publisher",1,tenant="B"))
        check("tenant-isolation",j.binding("B",key)==("VERIFIED",sha(a)))
        j.close()
        j=Journal(path)
        check("restart-preserves-conflict",j.binding("A",key)==("CONFLICT",None))
        before=j.db.execute("SELECT count(*) FROM events").fetchone()[0]
        j.close()
        # Real abrupt process exit after uncommitted SQLite insertion.
        child="import sqlite3,os,sys;c=sqlite3.connect(sys.argv[1]);c.execute('INSERT INTO events VALUES(?,?,?,?,?,?,?)',('A','crash',1,'crash',1,b'{}','x'));os._exit(23)"
        p=subprocess.run([sys.executable,"-c",child,str(path)])
        check("abrupt-child-exit",p.returncode==23)
        j=Journal(path)
        check("uncommitted-event-absent",j.db.execute("SELECT count(*) FROM events").fetchone()[0]==before)
        j.revoke("A",1)
        check("revoke-denies-old-epoch",not j.permit("A",1,key,"probe",15,True))
        denied("old-event-replay-denied",lambda:j.ingest(first),"STALE_EPOCH")
        check("revocation-preserves-historical-rows",j.db.execute("SELECT count(*) FROM events").fetchone()[0]==before)
        check("new-epoch-binding-unknown",j.binding("A",key)==("UNKNOWN",None))
        j.ingest(event("a2","publisher",1,epoch=2))
        j.ingest(event("p-new","probe",1,kind="probe",epoch=2,status="AVAILABLE"))
        check("new-epoch-requalified",j.permit("A",2,key,"probe",11,True))
        check("other-tenant-not-revoked",j.binding("B",key)==("VERIFIED",sha(a)))
        j.close()
        j=Journal(path)
        check("revocation-durable",j.epoch("A")==2 and not j.permit("A",1,key,"probe",11,True))
        check("sqlite-integrity",j.db.execute("PRAGMA integrity_check").fetchone()[0]=="ok")
        count=j.db.execute("SELECT count(*) FROM events").fetchone()[0]
        j.close()
    emit("identity",dict(assertions=len(tests),checks=tests,historical_events=count,
                         limits="single-writer generated reference, epoch reset is controlled test action; no HLIB or production authorization, multiwriter race or power-loss proof"))
    print("FCDE_R2_IDENTITY_PASS",flush=True)
if __name__=="__main__":
    confined()
    {"economics":economics,"identity":identity}[sys.argv[1]]()
