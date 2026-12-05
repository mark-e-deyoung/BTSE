#!/usr/bin/env python3
"""Generated fixture experiments. Not provider, semantic or production qualification."""
import collections
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import itertools
import json
import math
from pathlib import Path
import random
import statistics
import subprocess
import sys
import threading
from urllib.parse import urlsplit, parse_qs

OUT=Path("fcde-r3-results")
def enc(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
def digest(x):return hashlib.sha256(enc(x)).hexdigest()
def emit(name,data):
    OUT.mkdir(exist_ok=True)
    (OUT/(name+".json")).write_bytes(enc(data)+b"\n")
    print(name.upper(),json.dumps(data,ensure_ascii=False,sort_keys=True),flush=True)
def confined():
    assert {x["ifname"] for x in json.loads(subprocess.check_output(["ip","-j","link","show"]))}=={"lo"}
    assert not json.loads(subprocess.check_output(["ip","-j","route","show"]))
    assert not json.loads(subprocess.check_output(["ip","-j","-6","route","show","default"]))
def states(seed):
    rng=random.Random(seed)
    result=[]
    for source in range(5):
        history=[]
        rows={f"{source}:{j}": {"id":f"{source}:{j}","rev":0,"text":"fixture "+("x"*rng.randint(64,256))} for j in range(30)}
        history.append(rows.copy())
        for epoch in range(1,6):
            rows=rows.copy()
            for old in rng.sample(list(rows),6):
                prev=rows.pop(old)
                key=old.split("-v")[0]+f"-v{epoch}"
                rows[key]={"id":key,"rev":epoch,"text":prev["text"]}
            history.append(rows)
        result.append(history)
    return result
def delta(old,new,base,target):
    changes=[]
    for k in sorted(old.keys()-new.keys()):changes.append({"op":"delete","id":k})
    for k in sorted(new):
        if k not in old or old[k]!=new[k]:changes.append({"op":"put","id":k,"row":new[k]})
    for i,x in enumerate(changes):x["seq"]=i+1
    return {"base":base,"target":target,"count":len(changes),"changes":changes,"state_sha256":digest(new)}
def fault(seed,source,epoch,rate):
    r=random.Random(seed*10000+source*100+epoch)
    if r.random()>=rate:return "none"
    return r.choice(["drop","tamper","stale","unavailable","duplicate"])
class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(self,*a):pass
    def do_GET(self):
        q=parse_qs(urlsplit(self.path).query)
        source,target,base=(int(q[k][0]) for k in ("source","target","base"))
        hist=self.server.history[source]
        assert 0<=target<len(hist) and 0<=base<=target
        f=fault(self.server.seed,source,target,self.server.rate) if target else "none"
        path=urlsplit(self.path).path
        if path=="/snapshot":
            # Independent deterministic fixture repair failure on some faulted epochs.
            if target and f!="none" and (source+target+self.server.seed)%5==0:
                return self.respond(503,{"reason":"fixture snapshot unavailable"})
            return self.respond(200,{"target":target,"rows":hist[target],"state_sha256":digest(hist[target])})
        if path!="/delta":return self.respond(404,{})
        if f=="unavailable":return self.respond(503,{"reason":"fixture delta unavailable"})
        actual=target-1 if f=="stale" and target>base else target
        d=delta(hist[base],hist[actual],base,actual)
        if f=="drop" and d["changes"]:d["changes"].pop(len(d["changes"])//2)
        elif f=="tamper" and d["changes"]:
            put=next((x for x in d["changes"] if x["op"]=="put"),None)
            if put:put["row"]=dict(put["row"],text="corrupted")
        elif f=="duplicate" and d["changes"]:d["changes"].insert(1,dict(d["changes"][0]))
        self.respond(200,d)
    def respond(self,status,obj):
        body=enc(obj)
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Connection","close")
        self.end_headers();self.wfile.write(body)
class Client:
    def __init__(self,address):self.addr=address;self.body=0;self.requests=0
    def get(self,path,s,t,b):
        c=http.client.HTTPConnection(*self.addr,timeout=3)
        try:
            self.requests+=1
            c.request("GET",f"/{path}?source={s}&target={t}&base={b}",headers={"Connection":"close"})
            r=c.getresponse();raw=r.read(256*1024+1)
            assert len(raw)<=256*1024
            self.body+=len(raw)
            return r.status,json.loads(raw)
        finally:c.close()
def apply(rows,events):
    x=rows.copy()
    for e in events:
        if e["op"]=="delete":x.pop(e["id"],None)
        elif e["op"]=="put":x[e["id"]]=e["row"]
        else:raise ValueError("unsupported operation")
    return x
def verified(rows,base,target,d):
    if d["base"]!=base or d["target"]!=target:return None
    seen={}
    ordered=[]
    for e in d["changes"]:
        seq=e["seq"]
        if seq in seen:
            if seen[seq]!=enc(e):return None
            continue
        if seq!=len(ordered)+1:return None
        seen[seq]=enc(e);ordered.append(e)
    if len(ordered)!=d["count"]:return None
    x=apply(rows,ordered)
    return x if digest(x)==d["state_sha256"] else None
def feed_trial(server,mode):
    c=Client(server.server_address)
    cache={};cursor={}
    stats=collections.Counter()
    for epoch in range(6):
        for s in range(5):
            current=server.history[s][epoch]
            accepted=False
            if epoch==0 or mode=="snapshot":
                status,obj=c.get("snapshot",s,epoch,0)
                if status==200 and obj["target"]==epoch and digest(obj["rows"])==obj["state_sha256"]:
                    cache[s]=obj["rows"];cursor[s]=epoch;accepted=True
            else:
                status,obj=c.get("delta",s,epoch,cursor[s])
                if status==200:
                    if mode=="naive":
                        cache[s]=apply(cache[s],obj["changes"]);cursor[s]=epoch;accepted=True
                    else:
                        x=verified(cache[s],cursor[s],epoch,obj)
                        if x is not None:cache[s]=x;cursor[s]=epoch;accepted=True
                if not accepted and mode=="repair":
                    stats["repair_attempts"]+=1
                    status,obj=c.get("snapshot",s,epoch,0)
                    if status==200 and obj["target"]==epoch and digest(obj["rows"])==obj["state_sha256"]:
                        cache[s]=obj["rows"];cursor[s]=epoch;accepted=True;stats["repair_success"]+=1
            if epoch==0:assert accepted
            stats["checks"]+=1
            stats["truth_records"]+=len(current)
            if accepted:
                stats["fresh_claims"]+=1
                if cache[s]!=current:stats["false_complete"]+=1
                matches=sum(current.get(k)==v for k,v in cache[s].items())
                stats["correct_records"]+=matches
                stats["returned_records"]+=len(cache[s])
            else:stats["unknown"]+=1
    if mode!="naive":assert stats["false_complete"]==0
    return dict(mode=mode,requests=c.requests,body_bytes=c.body,**stats,
                recall=stats["correct_records"]/stats["truth_records"],
                precision=stats["correct_records"]/max(1,stats["returned_records"]),
                false_complete_rate=stats["false_complete"]/stats["checks"],
                unknown_rate=stats["unknown"]/stats["checks"])
def feeds():
    rows=[]
    modes=["naive","guard","repair","snapshot"]
    for seed,rate in itertools.product(range(201,206),(0.0,0.2,0.6)):
        with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
            server.seed=seed;server.rate=rate;server.history=states(seed)
            th=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True);th.start()
            order=modes.copy();random.Random(seed).shuffle(order)
            for mode in order:rows.append(dict(seed=seed,rate=rate,**feed_trial(server,mode)))
            server.shutdown();th.join()
    assert len(rows)==60
    assert any(x["false_complete"] for x in rows if x["mode"]=="naive" and x["rate"]>0)
    assert all(x["recall"]==1 for x in rows if x["rate"]==0)
    summary={}
    for rate in (0.0,0.2,0.6):
        summary[str(rate)]={}
        for mode in modes:
            cells=[x for x in rows if x["rate"]==rate and x["mode"]==mode]
            summary[str(rate)][mode]={k:statistics.mean(x[k] for x in cells) for k in ("recall","precision","false_complete_rate","unknown_rate","body_bytes","requests")}
    OUT.mkdir(exist_ok=True);(OUT/"feed-cells.json").write_bytes(enc(rows)+b"\n")
    emit("feeds",dict(runs=len(rows),source_epoch_episodes=sum(x["checks"] for x in rows),summary=summary,
         limits="actual loopback HTTP JSON fixture, response-body bytes only; synthetic authenticated-as-fixture checkpoint, no real provider/source authenticity or OAI-PMH/ResourceSync conformance"))
    print("FCDE_R3_FEEDS_PASS",flush=True)
LANGS=("en","de","th")
ANCESTRY=("syndicate","syndicate","syndicate","publisher-b","publisher-c")
def ranked_fixture(seed,q,quality):
    r=random.Random(seed*1000+q)
    lang=LANGS[q//10]
    relevant=set(r.sample(range(48),12))
    grade={i:r.randint(1,3) for i in sorted(relevant)}
    shared_pool=r.sample(range(48),23)
    pools=[shared_pool]*3+[r.sample(range(48),23),r.sample(range(48),23)]
    # Shared upstream ranks are intentionally correlated; language lanes have differing score noise.
    noise={i:r.random()*3 for i in range(48)}
    rankings=[];hints=[]
    for s,pool in enumerate(pools):
        strength=1.6 if quality=="strong" else .45
        score={i:strength*grade.get(i,0)+(noise[i] if s<3 else r.random()*3)+r.random()*.25 for i in pool}
        if lang=="th" and s<3:score={i:v*.8+r.random()*.5 for i,v in score.items()}
        ranking=sorted(pool,key=lambda i:(-score[i],i))[:15]
        rankings.append(ranking)
        # Controlled noisy source hint, not a learned or real classifier.
        signal=sum(grade.get(i,0) for i in ranking)/45
        hints.append(signal+r.random()*(.15 if quality=="strong" else .9))
    return lang,grade,rankings,hints
def fusion(rankings,sources,aware):
    scores=collections.defaultdict(dict)
    for s in sources:
        ancestor=ANCESTRY[s] if aware else str(s)
        for pos,i in enumerate(rankings[s],1):
            scores[i][ancestor]=max(scores[i].get(ancestor,0),1/(60+pos))
    return sorted(scores,key=lambda i:(-sum(scores[i].values()),i))
def dcg(items,grade,k):
    return sum((2**grade.get(i,0)-1)/math.log2(pos+2) for pos,i in enumerate(items[:k]))
def ranking():
    rows=[]
    for seed,quality in itertools.product(range(301,306),("weak","strong")):
        queries=[ranked_fixture(seed,q,quality) for q in range(30)]
        arms=list(itertools.product(("all","adaptive"),("raw","aware")));random.Random(seed).shuffle(arms)
        for selection,method in arms:
            for q,(lang,grade,rankings,hints) in enumerate(queries):
                if selection=="all":sources=list(range(5))
                else:
                    sources=[]
                    for s in sorted(range(5),key=lambda s:(-hints[s],s)):
                        if ANCESTRY[s] not in {ANCESTRY[x] for x in sources}:sources.append(s)
                        if len(sources)==2:break
                ranked=fusion(rankings,sources,method=="aware")
                ideal=sorted(grade,key=lambda i:-grade[i])
                rows.append(dict(seed=seed,quality=quality,selection=selection,method=method,query=q,lang=lang,
                    ndcg10=dcg(ranked,grade,10)/dcg(ideal,grade,10),
                    recall10=len(set(ranked[:10])&set(grade))/len(grade),
                    recall50=len(set(ranked[:50])&set(grade))/len(grade),
                    bytes=sum(len(enc({"source":s,"ids":rankings[s]})) for s in sources),
                    sources=len(sources),ancestors=len({ANCESTRY[s] for s in sources})))
    assert len(rows)==1200
    assert all(0<=x["ndcg10"]<=1+1e-12 and 0<=x["recall50"]<=1 for x in rows)
    # Exact duplicate syndication cannot inflate a known ancestor's max-score contribution.
    rank=[[0,1],[0,1],[0,1],[1,2],[3,4]]
    assert fusion(rank,[0,3,4],True)==fusion(rank,[0,1,2,3,4],True)
    summary={}
    for quality,selection,method in itertools.product(("weak","strong"),("all","adaptive"),("raw","aware")):
        cells=[x for x in rows if (x["quality"],x["selection"],x["method"])==(quality,selection,method)]
        summary["/".join((quality,selection,method))]={k:statistics.mean(x[k] for x in cells) for k in ("ndcg10","recall10","recall50","bytes","sources","ancestors")}
        summary["/".join((quality,selection,method))]["by_lang"]={l:statistics.mean(x["ndcg10"] for x in cells if x["lang"]==l) for l in LANGS}
    OUT.mkdir(exist_ok=True);(OUT/"ranking-cells.json").write_bytes(enc(rows)+b"\n")
    emit("ranking",dict(arms=40,query_episodes=len(rows),paired_seeds=5,summary=summary,
        limits="generated relevance, language strata not actual translations, perfect known source ancestry, synthetic ranked-ID byte sizes and hints; no production retrieval or human judgments"))
    print("FCDE_R3_RANKING_PASS",flush=True)
if __name__=="__main__":
    confined()
    {"feeds":feeds,"ranking":ranking}[sys.argv[1]]()
