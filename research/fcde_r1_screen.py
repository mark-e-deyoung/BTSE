#!/usr/bin/env python3
"""Generated-only FCDE screening. All costs are modeled application bytes."""
import base64
import collections
import hashlib
import itertools
import json
import random
import statistics
import subprocess
import sys
import time
from pathlib import Path

OUT=Path("fcde-results")
def emit(name,data):
    OUT.mkdir(exist_ok=True)
    (OUT/(name+".json")).write_text(json.dumps(data,ensure_ascii=False,sort_keys=True,indent=2)+"\n")
    print(name.upper(),json.dumps(data,ensure_ascii=False,sort_keys=True),flush=True)

def confined():
    names={x["ifname"] for x in json.loads(subprocess.check_output(["ip","-j","link","show"]))}
    assert names=={"lo"},names
    assert not json.loads(subprocess.check_output(["ip","-j","route","show"]))

LANG={"en":["astronomy","garden","maps","music","water","weather","history","geometry","forests","birds"],
      "de":["Astronomie","Garten","Karten","Musik","Wasser","Wetter","Geschichte","Geometrie","Wälder","Vögel"],
      "th":["ดาราศาสตร์","สวน","แผนที่","ดนตรี","น้ำ","อากาศ","ประวัติศาสตร์","เรขาคณิต","ป่าไม้","นก"]}
SOURCES=5
BUDGET=7000
CAP=8
def encode(rec):
    return len(json.dumps(rec,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode())
def make(seed,overlap,drift):
    r=random.Random(seed)
    snap=[[] for _ in range(SOURCES)]
    current=[[] for _ in range(SOURCES)]
    queries=[]
    for lang,topics in LANG.items():
        for q,term in enumerate(topics):
            queries.append((lang,term))
            shared=set(r.sample(range(10),overlap//10))
            changed=set(r.sample(range(10),drift//10))
            for j in range(10):
                srcs=list(range(SOURCES)) if j in shared else [r.randrange(SOURCES)]
                item=f"{lang}-{q}-{j}"
                grade=r.randint(1,3)
                for s in srcs:
                    base={"source":s,"id":item,"lang":lang,"term":term,"rank":r.random(),
                          "title":term+" "+str(j),"description":"synthetic "*r.randint(16,35),
                          "revision":0,"grade":grade}
                    snap[s].append(base)
                    new=dict(base)
                    if j in changed:
                        new.update(id=item+"-new",revision=1,title=term+" revised "+str(j))
                    current[s].append(new)
    return snap,current,queries

def screen_query(mode,snap,current,query,failed,seed):
    lang,term=query
    def matches(rows):
        return [r for r in rows if r["lang"]==lang and r["term"]==term]
    oracle={r["id"]:r["grade"] for group in current for r in matches(group)}
    expected={(r["source"],r["id"],r["revision"]) for group in current for r in matches(group)}
    candidates={}
    live_obs=[]
    cost=0
    contacts=[]
    def add(r,fresh):
        k=r["id"]
        # Live evidence ranks above cached-only records; do not erase cached ancestry.
        score=(fresh,r["rank"],k)
        if k not in candidates or score>candidates[k][0]:
            candidates[k]=(score,r)
    if mode in ("cache","hybrid"):
        for group in snap:
            for rec in matches(group): add(rec,False)
    order=list(range(2 if mode=="baseline" else SOURCES))
    random.Random(str((seed,lang,term))).shuffle(order)
    if mode=="hybrid":
        order.sort(key=lambda s:len(matches(snap[s])),reverse=True)
    if mode!="cache":
        for s in order:
            if cost+96>BUDGET: break
            cost+=96
            contacts.append({"source":s,"status":"unknown" if s==failed else "complete"})
            if s==failed: continue
            rows=sorted(matches(current[s]),key=lambda r:(-r["rank"],r["id"]))
            for rec in rows[:CAP]:
                b=encode(rec)
                if cost+b>BUDGET:
                    contacts[-1]["status"]="budget_partial"
                    break
                cost+=b
                live_obs.append(rec)
                add(rec,True)
            if len(rows)>CAP and contacts[-1]["status"]=="complete":
                contacts[-1]["status"]="provider_capped"
            if contacts[-1]["status"]=="budget_partial": break
    assert cost<=BUDGET
    ranked=sorted(candidates,key=lambda k:candidates[k][0],reverse=True)[:50]
    truth_hits=sum(k in oracle for k in ranked)
    fresh={r["id"] for r in live_obs if (r["source"],r["id"],r["revision"]) in expected}
    # Independent truth set includes the unavailable source, not only reachable providers.
    import math
    def dcg(grades):
        return sum((2**g-1)/math.log2(i+2) for i,g in enumerate(grades))
    ideal=dcg(sorted(oracle.values(),reverse=True)[:10])
    return {"recall":truth_hits/len(oracle),"precision":truth_hits/max(1,len(ranked)),
            "ndcg10":dcg([oracle.get(k,0) for k in ranked[:10]])/ideal,
            "relevant":truth_hits,"fresh":len(fresh),"stale":sum(k not in oracle for k in ranked),
            "online_bytes":cost,"requests":len(contacts),
            "unknown":sum(x["status"]=="unknown" for x in contacts),
            "partial":sum(x["status"] in ("budget_partial","provider_capped") for x in contacts)}

def architecture():
    records=[]
    for seed,overlap,drift,outage in itertools.product(range(5),(20,80),(0,20),(0,1)):
        snap,current,queries=make(seed,overlap,drift)
        failed=(seed%SOURCES) if outage else None
        order=["baseline","live","cache","hybrid"]
        random.Random(seed*1000+overlap+drift+outage).shuffle(order)
        for mode in order:
            start=time.process_time()
            vals=[(lang,screen_query(mode,snap,current,(lang,term),failed,seed)) for lang,term in queries]
            ingest=sum(encode(x) for group in snap for x in group) if mode in ("cache","hybrid") else 0
            mean={k:statistics.mean(row[k] for _,row in vals) for k in vals[0][1]}
            rec=dict(seed=seed,overlap=overlap,drift=drift,outage=outage,mode=mode,
                     initial_ingest_bytes=ingest,online_budget=BUDGET,
                     epoch_bytes_per_query=mean["online_bytes"]+ingest/len(queries),
                     process_seconds=time.process_time()-start,**mean,
                     language_recall={lang:statistics.mean(row["recall"] for l,row in vals if l==lang) for lang in LANG})
            records.append(rec)
    assert len(records)==160
    assert sum(x["mode"]!="baseline" for x in records)==120
    metrics=("recall","precision","ndcg10","relevant","fresh","stale","online_bytes","epoch_bytes_per_query","unknown","partial","process_seconds")
    summary={m:{k:statistics.mean(x[k] for x in records if x["mode"]==m) for k in metrics} for m in ("baseline","live","cache","hybrid")}
    strata={}
    for overlap,drift,outage in itertools.product((20,80),(0,20),(0,1)):
        cell=[x for x in records if (x["overlap"],x["drift"],x["outage"])==(overlap,drift,outage)]
        strata[f"{overlap}/{drift}/{outage}"]={m:{k:statistics.mean(x[k] for x in cell if x["mode"]==m) for k in ("recall","fresh","online_bytes","epoch_bytes_per_query")} for m in ("baseline","live","cache","hybrid")}
    paired=[]
    for x in records:
        if x["mode"]!="hybrid": continue
        live=next(z for z in records if z["mode"]=="live" and all(z[k]==x[k] for k in ("seed","overlap","drift","outage")))
        paired.append({"seed":x["seed"],"overlap":x["overlap"],"drift":x["drift"],"outage":x["outage"],"recall_delta":x["recall"]-live["recall"],"epoch_bytes_delta":x["epoch_bytes_per_query"]-live["epoch_bytes_per_query"]})
    OUT.mkdir(exist_ok=True)
    (OUT/"architecture-cells.json").write_text(json.dumps(records,ensure_ascii=False,sort_keys=True,indent=2))
    (OUT/"architecture-paired.json").write_text(json.dumps(paired,sort_keys=True,indent=2))
    emit("architecture",{"modeled":True,"design_cells":24,"paired_seeds":5,"runs":120,"baseline_runs":40,
          "query_episodes":3600,"baseline_episodes":1200,"source_record_cap":CAP,
          "online_budget_bytes":BUDGET,"queries_per_epoch":30,"summary":summary,"strata":strata,
          "language_recall":{m:{lang:statistics.mean(x["language_recall"][lang] for x in records if x["mode"]==m) for lang in LANG} for m in summary}})
    print("FCDE_ARCHITECTURE_PASS",flush=True)

def digest(b): return hashlib.sha256(b).hexdigest()
def raw_cid(b):
    # CIDv1 raw codec, sha2-256 multihash, base32 multibase.
    return "b"+base64.b32encode(b"\x01\x55\x12\x20"+hashlib.sha256(b).digest()).decode().lower().rstrip("=")
def make_obs(src,kind,value,payload=None,claim=None,ancestor=None,scope="file",title="same title",expires=100):
    return {"source":src,"native":{"namespace":kind,"value":value,"scope":scope},
            "computed_sha256":digest(payload) if payload is not None else None,
            "claimed_sha256":claim,"ancestor":ancestor or src,"title":title,"expires":expires}
def project(obs,now):
    # Claims without independently computed bytes do not establish exact identity.
    by_native=collections.defaultdict(list)
    by_bytes=collections.defaultdict(list)
    rejected=[]
    for o in obs:
        n=o["native"]
        by_native[(n["namespace"],n["scope"],n["value"])].append(o)
        actual=o["computed_sha256"]
        if actual and o["claimed_sha256"] and actual!=o["claimed_sha256"]:
            rejected.append(o["source"]); continue
        if actual: by_bytes[(n["scope"],"sha256",actual)].append(o)
    conflicts=[]
    for k,v in by_native.items():
        if len({o["computed_sha256"] for o in v if o["computed_sha256"]})>1:
            conflicts.append(list(k))
    return {"exact_groups":[{"scope":k[0],"digest":k[2],"sources":sorted(o["source"] for o in v),
                            "ancestor_count":len({o["ancestor"] for o in v})} for k,v in sorted(by_bytes.items())],
            "native_conflicts":sorted(conflicts),"rejected":sorted(rejected),
            "fresh":sorted(o["source"] for o in obs if now<o["expires"] and o["source"] not in rejected),
            "unverified":sorted(o["source"] for o in obs if not o["computed_sha256"])}
def identity():
    a=b"synthetic authorized file A\n"; b=b"synthetic authorized file B\n"
    # Real byte digests and CID computation; the other identifiers are opaque synthetic values.
    obs=[make_obs("http-A","http","https://example.invalid/a",a,ancestor="publisher"),
         make_obs("ipfs-A","cid",raw_cid(a),a,ancestor="publisher"),
         make_obs("nntp-claim","message-id","<a@example.invalid>",claim=digest(a),ancestor="publisher"),
         make_obs("different-edition","http","https://example.invalid/b",b),
         make_obs("forged-claim","http","https://example.invalid/forged",b,claim=digest(a)),
         make_obs("archive","artifact","archive-a",b"header"+a,scope="archive"),
         make_obs("typed-x","opaque-a","same",a),
         make_obs("typed-y","opaque-b","same",b),
         make_obs("manifest","bt-infohash","synthetic",a,scope="manifest"),
         make_obs("id-conflict-1","message-id","<collision@example.invalid>",a),
         make_obs("id-conflict-2","message-id","<collision@example.invalid>",b),
         make_obs("stale","http","https://example.invalid/stale",a,expires=20)]
    p=project(obs,50)
    group=next(x for x in p["exact_groups"] if x["digest"]==digest(a) and x["scope"]=="file")
    assert set(group["sources"])=={"http-A","ipfs-A","typed-x","id-conflict-1","stale"}
    assert group["ancestor_count"]==4
    assert p["rejected"]==["forged-claim"]
    assert p["unverified"]==["nntp-claim"]
    assert p["native_conflicts"]==[["message-id","file","<collision@example.invalid>"]]
    assert "stale" not in p["fresh"] and "http-A" in p["fresh"]
    assert "manifest" not in group["sources"] and "archive" not in group["sources"]
    assert "different-edition" not in group["sources"] and "typed-y" not in group["sources"]
    assert project(list(reversed(obs)),50)==p
    # Candidate equivalence links are deliberately excluded from exact identity.
    weak_edges=[("http-A","nntp-claim"),("nntp-claim","different-edition")]
    assert not any({"http-A","different-edition"}<=set(x["sources"]) for x in p["exact_groups"])
    # Scope is part of identity; do not let equal digest imply same distribution structure.
    emit("identity",{"case_count":12,"assertions":"all passed","weak_edges_not_promoted":weak_edges,"projection":p})
    print("FCDE_IDENTITY_PASS",flush=True)
if __name__=="__main__":
    confined()
    {"architecture":architecture,"identity":identity}[sys.argv[1]]()
