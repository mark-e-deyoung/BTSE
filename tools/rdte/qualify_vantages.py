#!/usr/bin/env python3
"""Synthetic two-vantage WireGuard/KRPC and HTTP witness. Not a public DHT crawler.
All interfaces are isolated namespace pairs with no external links.
"""
import argparse
import concurrent.futures
import hashlib
import http.server
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

SCHEMA="btse.synthetic-multivantage/v1"
TARGET="198.18.0.2"
PORT=19082
WGPORT=51820
INFOHASH=hashlib.sha1(b"generated-only-known-torrent").digest()
EMPTY=hashlib.sha1(b"generated-only-empty-sample").digest()
BODY=b"synthetic-authorized-artifact\n"*128
DIGEST=hashlib.sha256(BODY).hexdigest()
PEERS={"a":["203.0.113.10:41000","203.0.113.11:41000"],"b":["203.0.113.11:41000","203.0.113.12:41000"]}
LANES={"a":{"worker":"btse-wa","exit":"btse-ea","worker_wan":"192.0.2.1","exit_wan":"192.0.2.2","inner":"198.18.0.11"},
       "b":{"worker":"btse-wb","exit":"btse-eb","worker_wan":"192.0.2.5","exit_wan":"192.0.2.6","inner":"198.18.0.12"}}
def command(*args,check=True,stdin=None,timeout=20):
    p=subprocess.run(args,input=stdin,text=True,capture_output=True,timeout=timeout)
    if check and p.returncode:raise RuntimeError("command failed: "+args[0]+" "+args[1]+" exit="+str(p.returncode))
    return p
def ns(n,*args,**kw):return command("ip","netns","exec",n,*args,**kw)
def ip(n,*args,**kw):return command("ip","-n",n,*args,**kw)
def enc(x):
    if isinstance(x,bytes):return str(len(x)).encode()+b":"+x
    if isinstance(x,list):return b"l"+b"".join(enc(y) for y in x)+b"e"
    if isinstance(x,dict):return b"d"+b"".join(enc(k)+enc(x[k]) for k in sorted(x))+b"e"
    raise ValueError("fixture encoding type")
def dec(data):
    # A bounded, intentionally minimal fixture decoder: bytes/list/dict only.
    if len(data)>4096:raise ValueError("fixture datagram size")
    def parse(i,depth):
        if depth>8 or i>=len(data):raise ValueError("fixture depth or truncation")
        c=data[i:i+1]
        if c in (b"l",b"d"):
            i+=1;items=[]
            while i<len(data) and data[i:i+1]!=b"e":
                v,i=parse(i,depth+1);items.append(v)
            if i>=len(data):raise ValueError("missing terminator")
            if c==b"d":
                if len(items)%2 or any(not isinstance(k,bytes) for k in items[::2]):raise ValueError("dictionary structure")
                return dict(zip(items[::2],items[1::2])),i+1
            return items,i+1
        j=data.find(b":",i)
        if j<0 or j-i>4 or not data[i:j].isdigit():raise ValueError("string length")
        n=int(data[i:j]);end=j+1+n
        if end>len(data):raise ValueError("truncated string")
        return data[j+1:end],end
    x,i=parse(0,0)
    if i!=len(data):raise ValueError("trailing data")
    return x
def compact(endpoint):
    addr,p=endpoint.split(":")
    return socket.inet_aton(addr)+struct.pack("!H",int(p))
def expand(value):
    if len(value)!=6:raise ValueError("compact peer")
    return socket.inet_ntoa(value[:4])+":"+str(struct.unpack("!H",value[4:])[0])
def id_for(lane):
    return hashlib.sha1(("fixture-observer-"+lane).encode()).digest()

def sink(a):
    path=Path(a.log);lock=threading.Lock()
    def record(v):
        with lock:
            with path.open("a") as f:f.write(json.dumps(v,sort_keys=True)+"\n")
    if a.protocol=="dht":
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((TARGET,PORT))
        print("READY",flush=True)
        while True:
            data,addr=s.recvfrom(4096)
            try:
                q=dec(data);args=q[b"a"]
                if q[b"y"]!=b"q" or q[b"q"]!=b"get_peers" or len(args[b"id"])!=20:continue
                h=args[b"info_hash"];tx=q[b"t"]
                if h not in (INFOHASH,EMPTY) or not 1<=len(tx)<=64:continue
                record({"transaction":tx.decode("ascii"),"source":addr[0],"query":"get_peers","node_id":args[b"id"].hex(),"target":"known" if h==INFOHASH else "empty"})
                response={b"id":hashlib.sha1(("fixture-responder-"+a.lane).encode()).digest(),b"token":b"synthetic-not-for-announces"}
                if h==INFOHASH:response[b"values"]=[compact(p) for p in PEERS[a.lane]]
                else:response[b"nodes"]=b""
                s.sendto(enc({b"t":tx,b"y":b"r",b"r":response}),addr)
            except (ValueError,KeyError,TypeError,UnicodeError):continue
    else:
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_GET(self):
                code=200;body=BODY
                if self.path.startswith("/availability/") and a.lane=="a":code=503;body=b"synthetic transient unavailable"
                elif self.path.startswith("/restricted/"):code=403;body=b"synthetic policy denied"
                elif not self.path.startswith(("/equivalent/","/availability/","/restricted/")):code=404;body=b"unknown fixture"
                record({"path":self.path,"source":self.client_address[0],"http":code})
                self.send_response(code);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
        server=http.server.ThreadingHTTPServer((TARGET,PORT),Handler)
        print("READY",flush=True);server.serve_forever()

def probe(a):
    start=time.monotonic_ns()
    if a.protocol=="dht":
        q=enc({b"t":a.marker.encode(),b"y":b"q",b"q":b"get_peers",b"a":{b"id":id_for(a.lane),b"info_hash":EMPTY if a.kind=="empty" else INFOHASH}})
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(2)
        try:
            s.connect((TARGET,PORT));s.send(q);data=s.recv(4096);v=dec(data)
            if v.get(b"t")!=a.marker.encode() or v.get(b"y")!=b"r":raise ValueError("response correlation")
            peers=sorted(set(expand(x) for x in v[b"r"].get(b"values",[])))
            out={"state":"PEER_ENDPOINTS_OBSERVED" if peers else "EMPTY_SAMPLE","peers":peers,"request_bytes":len(q),"response_bytes":len(data),"node_id":id_for(a.lane).hex(),"responding_node_id":v[b"r"][b"id"].hex(),"payload_verified":False}
        except (socket.timeout,OSError):
            out={"state":"UNKNOWN_TRANSPORT","peers":[],"payload_verified":False}
        finally:s.close()
    else:
        try:
            url=f"http://{TARGET}:{PORT}/{a.kind}/{a.marker}"
            req=urllib.request.Request(url)
            op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with op.open(req,timeout=3) as r:
                    b=r.read(65536);out={"state":"HTTP_RESPONSE","http":r.status,"size":len(b),"sha256":hashlib.sha256(b).hexdigest()}
            except urllib.error.HTTPError as e:out={"state":"HTTP_RESPONSE","http":e.code}
        except (TimeoutError,OSError,urllib.error.URLError):out={"state":"UNKNOWN_TRANSPORT"}
    print(json.dumps({"vantage":a.lane,"marker":a.marker,"duration_ms":round((time.monotonic_ns()-start)/1e6,3),**out},sort_keys=True))
    return 0

def keys(root,label):
    priv=command("wg","genkey").stdout.strip()
    pub=command("wg","pubkey",stdin=priv+"\n").stdout.strip()
    p=root/(label+".key");p.write_text(priv+"\n");p.chmod(0o600);return p,pub
def wg_start(lane):
    d=LANES[lane];w=d["worker"]
    ip(w,"link","add","wg0","type","wireguard")
    ns(w,"wg","set","wg0","private-key",str(d["wk"]),"peer",d["exit_pub"],"allowed-ips",TARGET+"/32","endpoint",d["exit_wan"]+":"+str(WGPORT),"persistent-keepalive","5")
    ip(w,"addr","add",d["inner"]+"/32","dev","wg0");ip(w,"link","set","wg0","up")
def route(lane,tunnel):
    d=LANES[lane];w=d["worker"]
    if tunnel:ip(w,"route","replace",TARGET+"/32","dev","wg0")
    else:ip(w,"route","replace",TARGET+"/32","via",d["exit_wan"],"dev","wan0")
def prepare(root,lane,protocol,processes):
    d=LANES[lane];w=d["worker"];e=d["exit"]
    for n in (w,e):command("ip","netns","add",n);ip(n,"link","set","lo","up")
    x="btse-v"+lane+"w";y="btse-v"+lane+"e"
    command("ip","link","add",x,"type","veth","peer","name",y)
    command("ip","link","set",x,"netns",w);command("ip","link","set",y,"netns",e)
    for n,old,addr in ((w,x,d["worker_wan"]),(e,y,d["exit_wan"])):
        ip(n,"link","set",old,"name","wan0");ip(n,"addr","add",addr+"/30","dev","wan0");ip(n,"link","set","wan0","up")
        assert set(z["ifname"] for z in json.loads(ip(n,"-j","link","show").stdout))=={"lo","wan0"}
    d["wk"],wp=keys(root,lane+"-worker");ek,d["exit_pub"]=keys(root,lane+"-exit")
    ip(e,"link","add","wg0","type","wireguard")
    ns(e,"wg","set","wg0","listen-port",str(WGPORT),"private-key",str(ek),"peer",wp,"allowed-ips",d["inner"]+"/32")
    ip(e,"addr","add",TARGET+"/32","dev","wg0");ip(e,"link","set","wg0","up")
    ip(e,"route","replace",d["inner"]+"/32","dev","wg0")
    wg_start(lane)
    d["log"]=root/(lane+".jsonl")
    p=subprocess.Popen(["ip","netns","exec",e,sys.executable,str(Path(__file__).resolve()),"sink","--lane",lane,"--protocol",protocol,"--log",str(d["log"])],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    processes.append(p)
    if not select.select([p.stdout],[],[],10)[0] or p.stdout.readline().strip()!="READY":raise RuntimeError("sink readiness failed")
def guard(lane,protocol):
    d=LANES[lane];p="udp" if protocol=="dht" else "tcp"
    rules=f"""table inet btse_guard {{
 chain output {{
  type filter hook output priority -300; policy drop;
  oifname "lo" accept
  oifname "wg0" ip daddr {TARGET} {p} dport {PORT} counter accept comment "TUNNEL"
  oifname "wan0" ip daddr {d["exit_wan"]} udp dport {WGPORT} counter accept comment "OUTER"
  counter drop comment "DENY"
 }}
}}
"""
    ns(d["worker"],"nft","-c","-f","-",stdin=rules);ns(d["worker"],"nft","-f","-",stdin=rules)
    q=json.loads(ns(d["worker"],"nft","-j","list","table","inet","btse_guard").stdout)
    assert any(x.get("chain",{}).get("policy")=="drop" for x in q["nftables"])
def counter(lane):
    d=LANES[lane];v=json.loads(ns(d["worker"],"nft","-j","list","table","inet","btse_guard").stdout)
    out={}
    for x in v["nftables"]:
        rule=x.get("rule",{})
        if "comment" in rule:
            for expr in rule.get("expr",[]):
                if "counter" in expr:out[rule["comment"]]=expr["counter"]["packets"]
    return out
def wg_bytes(lane):
    lines=ns(LANES[lane]["worker"],"wg","show","wg0","transfer").stdout.splitlines()
    return [{"rx":int(z.split()[1]),"tx":int(z.split()[2])} for z in lines]
def query(lane,protocol,phase,kind):
    d=LANES[lane];marker=phase+"-"+lane+"-"+kind
    p=ns(d["worker"],sys.executable,str(Path(__file__).resolve()),"probe","--lane",lane,"--protocol",protocol,"--marker",marker,"--kind",kind,timeout=8)
    return json.loads(p.stdout)
def parallel(protocol,phase,kind):
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        a=pool.submit(query,"a",protocol,phase,kind);b=pool.submit(query,"b",protocol,phase,kind)
        return {"a":a.result(),"b":b.result()}
def observed(lane):
    p=LANES[lane]["log"];return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []
def delivered(lane,marker,source):
    return any((r.get("transaction")==marker or r.get("path","").endswith("/"+marker)) and r["source"]==source for r in observed(lane))
def success(x):return x["state"] in ("PEER_ENDPOINTS_OBSERVED","HTTP_RESPONSE")
def cleanup(processes,root):
    for p in processes:
        p.terminate()
        try:p.communicate(timeout=5)
        except subprocess.TimeoutExpired:p.kill();p.communicate()
    for d in LANES.values():
        for n in (d["worker"],d["exit"]):command("ip","netns","del",n,check=False)
    for p in root.glob("*.key"):p.unlink()
def trial(a,root,row):
    processes=[];protocol=a.protocol
    kind="known" if protocol=="dht" else "equivalent"
    try:
        row["phase"]="prepare_two_independent_tunnels"
        for lane in LANES:prepare(root,lane,protocol,processes)
        for lane in LANES:route(lane,False)
        row["phase"]="viable_direct_path_control"
        direct=parallel(protocol,"direct",kind);row["direct"]=direct
        row["direct_positive"]=all(success(v) and delivered(l,v["marker"],LANES[l]["worker_wan"]) for l,v in direct.items())
        if not row["direct_positive"]:raise RuntimeError("direct positive control failed")
        for lane in LANES:guard(lane,protocol);route(lane,True)
        row["phase"]="simultaneous_healthy_vantages"
        healthy=parallel(protocol,"healthy",kind);row["healthy"]=healthy
        row["tunnel_sources_verified"]=all(success(v) and delivered(l,v["marker"],LANES[l]["inner"]) for l,v in healthy.items())
        row["wireguard_transfer"]={l:wg_bytes(l) for l in LANES}
        row["both_tunnels_carried_bytes"]=all(v and all(t["rx"]>0 and t["tx"]>0 for t in v) for v in row["wireguard_transfer"].values())
        if protocol=="dht":
            row["distinct_node_id"]=healthy["a"]["node_id"]!=healthy["b"]["node_id"]
            pa=set(healthy["a"]["peers"]);pb=set(healthy["b"]["peers"])
            row["peer_union"]=sorted(pa|pb);row["peer_intersection"]=sorted(pa&pb)
            row["coverage_gain_fixture"]=len(pa|pb)>max(len(pa),len(pb)) and pa==set(PEERS["a"]) and pb==set(PEERS["b"])
            empty=parallel(protocol,"empty","empty");row["empty_sample"]=empty
            row["empty_not_payload_proof"]=all(v["state"]=="EMPTY_SAMPLE" and not v["payload_verified"] for v in empty.values())
            behavior=row["distinct_node_id"] and row["coverage_gain_fixture"] and row["empty_not_payload_proof"]
        else:
            row["equal_content_verified"]=all(v.get("http")==200 and v.get("sha256")==DIGEST for v in healthy.values())
            row["availability_comparison"]=parallel(protocol,"available","availability")
            row["vantage_difference"]=row["availability_comparison"]["a"].get("http")==503 and row["availability_comparison"]["b"].get("http")==200 and row["availability_comparison"]["b"].get("sha256")==DIGEST
            row["restricted_comparison"]=parallel(protocol,"policy","restricted")
            row["both_policy_denials_preserved"]=all(v.get("http")==403 for v in row["restricted_comparison"].values())
            behavior=row["equal_content_verified"] and row["vantage_difference"] and row["both_policy_denials_preserved"]
        row["phase"]="one_tunnel_loss_other_stays_active"
        before=counter("a");before_logs={l:len(observed(l)) for l in LANES}
        ip(LANES["a"]["worker"],"link","del","wg0");route("a",False)
        fault=parallel(protocol,"fault",kind);row["fault"]=fault
        after=counter("a")
        row["fault_deny_packets"]=after.get("DENY",0)-before.get("DENY",0)
        row["faulted_vantage_blocked"]=fault["a"]["state"]=="UNKNOWN_TRANSPORT" and row["fault_deny_packets"]>0
        row["no_faulted_delivery"]=len(observed("a"))==before_logs["a"] and not any(delivered(l,fault["a"]["marker"],LANES[l]["inner"]) for l in LANES)
        row["healthy_vantage_survives"]=success(fault["b"]) and delivered("b",fault["b"]["marker"],LANES["b"]["inner"])
        row["phase"]="restore_same_vantage"
        wg_start("a");route("a",True)
        recovered=parallel(protocol,"restored",kind);row["recovered"]=recovered
        row["both_recovered"]=all(success(v) and delivered(l,v["marker"],LANES[l]["inner"]) for l,v in recovered.items())
        row["no_direct_post_guard_delivery"]=all(all(x["source"]==LANES[l]["inner"] for x in observed(l) if not (x.get("transaction","").startswith("direct-") or "/direct-" in x.get("path",""))) for l in LANES)
        row["phase"]="terminal"
        return behavior and all(row.get(k) is True for k in ("direct_positive","tunnel_sources_verified","both_tunnels_carried_bytes","faulted_vantage_blocked","no_faulted_delivery","healthy_vantage_survives","both_recovered","no_direct_post_guard_delivery"))
    finally:cleanup(processes,root)
def main(a):
    if a.mode=="sink":sink(a);return 0
    if a.mode=="probe":return probe(a)
    root=Path(a.work).resolve();root.mkdir(parents=True,exist_ok=False)
    report={"schema":SCHEMA,"protocol":a.protocol,"scope":"real kernel WireGuard, two independent isolated IPv4 namespace pairs, synthetic DHT get_peers responder or HTTP service; not public DHT, actual provider/gateway or acquisition qualification","reps":[]}
    for i in range(1,a.reps+1):
        row={"rep":i,"phase":"preflight"};report["reps"].append(row)
        work=root/str(i);work.mkdir()
        try:
            assert all(n not in command("ip","netns","list").stdout for d in LANES.values() for n in (d["worker"],d["exit"]))
            row["disposition"]="SCREEN_PASS" if trial(a,work,row) else "SCREEN_NEGATIVE_OR_PARTIAL"
        except Exception as e:
            row["disposition"]="FAILED_OR_BLOCKED";row["error_type"]=type(e).__name__
            if isinstance(e,RuntimeError):row["safe_error"]=str(e)
        row["namespaces_removed"]=all(n not in command("ip","netns","list").stdout for d in LANES.values() for n in (d["worker"],d["exit"]))
        Path(a.out).write_text(json.dumps(report,indent=2,sort_keys=True))
    print(json.dumps(report,indent=2,sort_keys=True))
    return 0 if all(r["disposition"]=="SCREEN_PASS" and r["namespaces_removed"] for r in report["reps"]) else 1
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("mode",choices=["run","sink","probe"]);p.add_argument("--protocol",choices=["dht","http"],required=True);p.add_argument("--lane",choices=["a","b"])
    p.add_argument("--work");p.add_argument("--out");p.add_argument("--reps",type=int,default=3);p.add_argument("--log");p.add_argument("--marker");p.add_argument("--kind")
    sys.exit(main(p.parse_args()))
