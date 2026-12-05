#!/usr/bin/env python3
"""Generated-only, one NIC / shared-router multi-exit packet and session witness.
All interfaces are disposable network namespaces; no actual provider or site.
"""
import argparse
import concurrent.futures
import hashlib
import http.client
import http.server
import json
from pathlib import Path
import select
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from qualify_vantages import command as cmd, ns, ip, keys

SCHEMA="btse.synthetic-single-interface/v1"
C="btse-facade-client";R="btse-facade-router"
V4="198.18.0.2";V6="fd00:13::2";PORT=19091
C4="172.31.251.10";C6="fd00:11::10"
LANES={"a":{"exit":"btse-facade-a","r4":"192.0.2.1","e4":"192.0.2.2","r6":"fd00:21:a::1","e6":"fd00:21:a::2","wg":"wga","wan":"wa","mark":101,"inner4":"198.18.1.1","inner6":"fd00:31:a::1"},
       "b":{"exit":"btse-facade-b","r4":"192.0.2.5","e4":"192.0.2.6","r6":"fd00:21:b::1","e6":"fd00:21:b::2","wg":"wgb","wan":"wb","mark":102,"inner4":"198.18.2.1","inner6":"fd00:31:b::1"}}
BODY=b"generated-equivalent-artifact\n"*128
DIGEST=hashlib.sha256(BODY).hexdigest()

def target(family):return V4 if family==4 else V6
def address(n,dev,v4,v6):
    ip(n,"addr","add",v4,"dev",dev)
    ip(n,"-6","addr","add",v6,"dev",dev,"nodad")
    ip(n,"link","set",dev,"up")
    ns(n,"sysctl","-w","net.ipv4.conf."+dev+".rp_filter=0")
def link(a,b,an,bn,short):
    x="bts"+short+"a";y="bts"+short+"b"
    cmd("ip","link","add",x,"type","veth","peer","name",y)
    cmd("ip","link","set",x,"netns",a);cmd("ip","link","set",y,"netns",b)
    ip(a,"link","set",x,"name",an);ip(b,"link","set",y,"name",bn)
def routes(lane,via_tunnel):
    d=LANES[lane];table=str(d["mark"])
    for family,t,c,e in ((4,V4,C4,d["e4"]),(6,V6,C6,d["e6"])):
        fam="-"+str(family);suffix="/32" if family==4 else "/128"
        if via_tunnel:
            ip(R,fam,"route","replace",t+suffix,"dev",d["wg"],"table",table)
            ip(d["exit"],fam,"route","replace",c+suffix,"dev","wg0")
        else:
            ip(R,fam,"route","replace",t+suffix,"via",e,"dev",d["wan"],"table",table)
            ip(d["exit"],fam,"route","replace",c+suffix,"via",d["r4"] if family==4 else d["r6"],"dev","wan0")
def main_direct(lane):
    d=LANES[lane]
    ip(R,"route","replace",V4+"/32","via",d["e4"],"dev",d["wan"])
    ip(R,"-6","route","replace",V6+"/128","via",d["e6"],"dev",d["wan"])
def start_router_tunnel(lane):
    d=LANES[lane];wg=d["wg"]
    ip(R,"link","add",wg,"type","wireguard")
    ns(R,"wg","set",wg,"private-key",str(d["rk"]),"peer",d["epub"],"allowed-ips",V4+"/32,"+V6+"/128","endpoint",d["e4"]+":51820","persistent-keepalive","5")
    address(R,wg,d["inner4"]+"/32",d["inner6"]+"/128")
def setup(root,procs,family):
    for n in (C,R,*[x["exit"] for x in LANES.values()]):
        cmd("ip","netns","add",n);ip(n,"link","set","lo","up")
        for k in ("all","default"):ns(n,"sysctl","-w","net.ipv4.conf."+k+".rp_filter=0")
    link(C,R,"lan0","lan0","lan")
    address(C,"lan0",C4+"/24",C6+"/64")
    address(R,"lan0","172.31.251.1/24","fd00:11::1/64")
    ip(C,"route","add","default","via","172.31.251.1")
    ip(C,"-6","route","add","default","via","fd00:11::1")
    ns(R,"sysctl","-w","net.ipv4.ip_forward=1")
    ns(R,"sysctl","-w","net.ipv6.conf.all.forwarding=1")
    for l,d in LANES.items():
        e=d["exit"]
        link(R,e,d["wan"],"wan0","wan"+l)
        address(R,d["wan"],d["r4"]+"/30",d["r6"]+"/64")
        address(e,"wan0",d["e4"]+"/30",d["e6"]+"/64")
        d["rk"],rpub=keys(root,l+"router");ek,d["epub"]=keys(root,l+"exit")
        ip(e,"link","add","wg0","type","wireguard")
        ns(e,"wg","set","wg0","listen-port","51820","private-key",str(ek),"peer",rpub,"allowed-ips",C4+"/32,"+C6+"/128,"+d["inner4"]+"/32,"+d["inner6"]+"/128")
        address(e,"wg0",V4+"/32",V6+"/128")
        start_router_tunnel(l)
        routes(l,False)
        d["log"]=root/(l+".jsonl")
        p=subprocess.Popen(["ip","netns","exec",e,sys.executable,str(Path(__file__).resolve()),"sink","--family",str(family),"--lane",l,"--log",str(d["log"])],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        procs.append(p)
        if not select.select([p.stdout],[],[],10)[0] or p.stdout.readline().strip()!="READY":raise RuntimeError("sink readiness failed")
        monitor=f"""table inet btse_witness {{
 chain input {{
  type filter hook input priority -310; policy accept;
  iifname "wan0" tcp dport {PORT} counter comment "DIRECT_TCP"
  iifname "wan0" udp dport {PORT} counter comment "DIRECT_UDP"
  iifname "wg0" tcp dport {PORT} counter comment "TUNNEL_TCP"
  iifname "wg0" udp dport {PORT} counter comment "TUNNEL_UDP"
 }}
}}
"""
        ns(e,"nft","-c","-f","-",stdin=monitor);ns(e,"nft","-f","-",stdin=monitor)
    main_direct("a")
def counters(n,table):
    q=json.loads(ns(n,"nft","-j","list","table","inet",table).stdout)
    result={}
    for x in q["nftables"]:
        rule=x.get("rule",{})
        if "comment" in rule:
            for e in rule.get("expr",[]):
                if "counter" in e:result[rule["comment"]]=e["counter"]["packets"]
    return result
def assignment(mode):
    if mode=="sticky":return "ct mark set 101"
    if mode=="other":return "ct mark set 102"
    return "ct mark set numgen inc mod 2 map { 0 : 101, 1 : 102 }"
def install_policy(mode):
    guard=f"""table inet btse_facade {{
 chain select_exit {{
  {assignment(mode)}
 }}
 chain classify {{
  type filter hook prerouting priority mangle; policy accept;
  iifname "lan0" ct mark 0 jump select_exit
  iifname "lan0" meta mark set ct mark
 }}
 chain forward {{
  type filter hook forward priority -300; policy drop;
  iifname "lan0" oifname "wga" ct mark 101 tcp dport {PORT} counter accept comment "A_TCP"
  iifname "lan0" oifname "wga" ct mark 101 udp dport {PORT} counter accept comment "A_UDP"
  iifname "lan0" oifname "wgb" ct mark 102 tcp dport {PORT} counter accept comment "B_TCP"
  iifname "lan0" oifname "wgb" ct mark 102 udp dport {PORT} counter accept comment "B_UDP"
  iifname "wga" oifname "lan0" ct mark 101 ct state established,related counter accept
  iifname "wgb" oifname "lan0" ct mark 102 ct state established,related counter accept
  iifname "lan0" oifname "wa" counter drop comment "DIRECT_A"
  iifname "lan0" oifname "wb" counter drop comment "DIRECT_B"
  counter drop comment "OTHER_DENY"
 }}
}}
"""
    ns(R,"nft","-c","-f","-",stdin=guard);ns(R,"nft","-f","-",stdin=guard)
    obj=json.loads(ns(R,"nft","-j","list","table","inet","btse_facade").stdout)
    assert any(z.get("chain",{}).get("hook")=="forward" and z["chain"].get("policy")=="drop" for z in obj["nftables"])
    for l,d in LANES.items():
        routes(l,True)
        for family in ("-4","-6"):
            ns(R,"ip",family,"rule","add","priority",str(d["mark"]),"fwmark",str(d["mark"]),"lookup",str(d["mark"]))
def change_policy(mode):
    rules="flush chain inet btse_facade select_exit\nadd rule inet btse_facade select_exit "+assignment(mode)+"\n"
    ns(R,"nft","-c","-f","-",stdin=rules);ns(R,"nft","-f","-",stdin=rules)
def sink(a):
    fam=socket.AF_INET if a.family==4 else socket.AF_INET6
    lock=threading.Lock();effects={}
    log=Path(a.log)
    def record(v):
        with lock:
            with log.open("a") as f:f.write(json.dumps(v,sort_keys=True)+"\n")
    class Server(http.server.ThreadingHTTPServer):address_family=fam;daemon_threads=True
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version="HTTP/1.1"
        def log_message(self,*_):pass
        def do_GET(self):
            path=urllib.parse.urlsplit(self.path).path
            marker=path.rsplit("/",1)[-1]
            record({"protocol":"tcp","marker":marker,"method":"GET","source":self.client_address[0],"port":self.client_address[1]})
            if path.startswith("/effect/"):
                with lock:n=effects.get(marker,0)
                data={"vantage":a.lane,"effect_count":n}
            else:data={"vantage":a.lane,"sha256":DIGEST,"size":len(BODY)}
            body=json.dumps(data).encode()
            self.send_response(200);self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body)
        def do_POST(self):
            marker=self.path.rsplit("/",1)[-1]
            if not self.path.startswith("/commit/"):self.send_error(404);return
            self.rfile.read(int(self.headers.get("Content-Length","0")))
            with lock:effects[marker]=effects.get(marker,0)+1
            record({"protocol":"tcp","marker":marker,"method":"POST","source":self.client_address[0],"port":self.client_address[1]})
            # Actual accepted effect, deliberately lose response. Client must
            # surface ambiguity and use explicit readback, not a blind retry.
            self.close_connection=True
            try:self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:pass
    udp=socket.socket(fam,socket.SOCK_DGRAM);udp.bind((target(a.family),PORT))
    def udp_loop():
        while True:
            data,addr=udp.recvfrom(1024)
            marker=data.decode("ascii")
            record({"protocol":"udp","marker":marker,"source":addr[0],"port":addr[1]})
            udp.sendto(json.dumps({"vantage":a.lane,"marker":marker}).encode(),addr)
    server=Server((target(a.family),PORT),Handler)
    threading.Thread(target=udp_loop,daemon=True).start()
    print("READY",flush=True);server.serve_forever()
def client(a):
    fam=socket.AF_INET if a.family==4 else socket.AF_INET6
    handles={}
    def perform(q):
        name=q["handle"];protocol=q["protocol"];marker=q["marker"]
        if q["new"]:
            if protocol=="tcp":
                s=http.client.HTTPConnection(target(a.family),PORT,timeout=float(q.get("timeout",1.5)))
            else:
                s=socket.socket(fam,socket.SOCK_DGRAM);s.settimeout(1.5);s.connect((target(a.family),PORT))
            handles[name]=s
        else:s=handles[name]
        try:
            if protocol=="tcp":
                if not q["new"] and s.sock is None:raise RuntimeError("original socket closed")
                method=q.get("method","GET");path=q.get("path","/request/")+marker
                s.request(method,path,body=b"x" if method=="POST" else None)
                response=s.getresponse();data=json.loads(response.read())
                if response.status!=200:raise RuntimeError("unexpected fixture HTTP status")
                return {"state":"RESPONSE","local_port":s.sock.getsockname()[1] if s.sock else None,**data}
            s.send(marker.encode());data=json.loads(s.recv(1024))
            return {"state":"RESPONSE","local_port":s.getsockname()[1],**data}
        except (OSError,http.client.HTTPException,RuntimeError) as e:
            return {"state":"UNKNOWN_TRANSPORT","error_type":type(e).__name__}
    print("READY",flush=True)
    for line in sys.stdin:
        q=json.loads(line)
        if q.get("stop"):break
        print(json.dumps(perform(q),sort_keys=True),flush=True)
    for s in handles.values():s.close()
def exchange(p,protocol,handle,marker,new=True,**kw):
    p.stdin.write(json.dumps({"protocol":protocol,"handle":handle,"marker":marker,"new":new,**kw})+"\n");p.stdin.flush()
    if not select.select([p.stdout],[],[],8)[0]:raise RuntimeError("bounded client timeout")
    return json.loads(p.stdout.readline())
def read_log(l):
    p=LANES[l]["log"]
    return [json.loads(s) for s in p.read_text().splitlines()] if p.exists() else []
def delivered(l,marker,protocol,port=None):
    return any(x["marker"]==marker and x["protocol"]==protocol and (port is None or x["port"]==port) for x in read_log(l))
def witness_counters():
    return {l:counters(d["exit"],"btse_witness") for l,d in LANES.items()}
def direct_counts(x):
    return {l:{k:n for k,n in v.items() if k.startswith("DIRECT")} for l,v in x.items()}
def valid(q):return q.get("state")=="RESPONSE" and q.get("vantage") in LANES
def cleanup(root,procs):
    for p in reversed(procs):
        p.terminate()
        try:p.communicate(timeout=5)
        except subprocess.TimeoutExpired:p.kill();p.communicate()
    for n in (C,R,*[d["exit"] for d in LANES.values()]):cmd("ip","netns","del",n,check=False)
    for p in root.glob("*.key"):p.unlink()
def trial(a,root,row):
    procs=[]
    try:
        row["phase"]="shared_router_and_single_client_interface"
        setup(root,procs,a.family)
        row["client_interfaces_before"]=sorted(x["ifname"] for x in json.loads(ip(C,"-j","link","show").stdout))
        assert row["client_interfaces_before"]==["lan0","lo"]
        row["client_routes_before"]={f:json.loads(ip(C,f,"-j","route","show").stdout) for f in ("-4","-6")}
        p=subprocess.Popen(["ip","netns","exec",C,sys.executable,str(Path(__file__).resolve()),"client","--family",str(a.family)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
        procs.append(p)
        if not select.select([p.stdout],[],[],10)[0] or p.stdout.readline().strip()!="READY":raise RuntimeError("client readiness failed")
        row["phase"]="viable_direct_route_control"
        # Preserve the cold TCP sample, then use an independent bounded,
        # read-only readiness probe before admitting protected workload flows.
        # This is not a retry of an application mutation or a relaxed guard.
        fam="-"+str(a.family)
        def neighbors():
            return {n:json.loads(ip(n,fam,"-j","neigh","show").stdout) for n in (C,R,LANES["a"]["exit"])}
        row["direct_neighbors_before"]=neighbors()
        row["direct_cold_tcp"]=exchange(p,"tcp","cold-tcp","direct-cold-tcp")
        row["direct_cold_sink"]=witness_counters()
        row["direct_cold_marker_received"]=delivered("a","direct-cold-tcp","tcp")
        row["direct_neighbors_after_cold"]=neighbors()
        ping=ns(C,"ping",fam,"-c","1","-W","3",target(a.family),check=False,timeout=6)
        row["direct_readiness_icmp_exit"]=ping.returncode
        row["direct_neighbors_after_probe"]=neighbors()
        row["direct_positive"]={"tcp":exchange(p,"tcp","direct-tcp","direct-tcp",timeout=5),"udp":exchange(p,"udp","direct-udp","direct-udp")}
        row["direct_control_sink"]=witness_counters()
        row["direct_control_verified"]=all(valid(v) and v["vantage"]=="a" and delivered("a","direct-"+proto,proto) for proto,v in row["direct_positive"].items())
        if not row["direct_control_verified"]:raise RuntimeError("bounded direct route readiness failed")
        row["phase"]="activate_gateway_policy"
        install_policy(a.profile)
        # Direct control sockets are never reused; new connections get marks.
        row["phase"]="same_nic_independent_flows"
        flows=[]
        for proto in ("tcp","udp"):
            for i in range(4):
                name=proto+str(i)
                first=exchange(p,proto,name,"first-"+name)
                again=exchange(p,proto,name,"again-"+name,new=False)
                flows.append({"protocol":proto,"handle":name,"first":first,"again":again})
        row["flows"]=flows
        row["flow_affinity"]=all(valid(x["first"]) and valid(x["again"]) and x["first"]["vantage"]==x["again"]["vantage"] and x["first"]["local_port"]==x["again"]["local_port"] and delivered(x["first"]["vantage"],"first-"+x["handle"],x["protocol"],x["first"]["local_port"]) and delivered(x["again"]["vantage"],"again-"+x["handle"],x["protocol"],x["again"]["local_port"]) for x in flows)
        row["flow_placement"]={proto:{l:sum(x["first"].get("vantage")==l for x in flows if x["protocol"]==proto) for l in LANES} for proto in ("tcp","udp")}
        row["expected_placement"]=all(v==({"a":4,"b":0} if a.profile=="sticky" else {"a":2,"b":2}) for v in row["flow_placement"].values())
        assert row["flow_affinity"] and row["expected_placement"]
        row["healthy_gateway"]=counters(R,"btse_facade")
        row["healthy_sink"]=witness_counters()
        row["wg_transfer"]={}
        for l,d in LANES.items():
            row["wg_transfer"][l]=[{"rx":int(z.split()[1]),"tx":int(z.split()[2])} for z in ns(R,"wg","show",d["wg"],"transfer").stdout.splitlines()]
        row["phase"]="ambiguous_http_effect"
        if a.profile=="sticky":
            result=exchange(p,"tcp","post","effect-one",method="POST",path="/commit/")
            readback=exchange(p,"tcp","observe","effect-one",path="/effect/")
            row["ambiguous_post"]=result
            row["effect_readback"]=readback
            row["no_blind_replay"]=result["state"]=="UNKNOWN_TRANSPORT" and readback.get("effect_count")==1 and sum(x.get("method")=="POST" and x["marker"]=="effect-one" for l in LANES for x in read_log(l))==1
            assert row["no_blind_replay"]
        row["phase"]="fault_one_exit_force_direct_route"
        before=counters(R,"btse_facade");sink_before=witness_counters()
        ip(R,"link","del",LANES["a"]["wg"]);routes("a",False)
        # Existing A conntrack binding is preserved. New explicitly admitted
        # flows can use B, not the original A session's socket.
        change_policy("other")
        fault=[]
        for x in flows:
            proto=x["protocol"];name=x["handle"]
            result=exchange(p,proto,name,"fault-"+name,new=False)
            fault.append({"handle":name,"protocol":proto,"assigned":x["first"]["vantage"],"result":result})
        row["fault_existing_flows"]=fault
        row["old_faulted_flows_blocked"]=all(x["result"]["state"]=="UNKNOWN_TRANSPORT" and not any(delivered(l,"fault-"+x["handle"],x["protocol"]) for l in LANES) for x in fault if x["assigned"]=="a")
        row["healthy_existing_flows_preserved"]=all(valid(x["result"]) and x["result"]["vantage"]=="b" and delivered("b","fault-"+x["handle"],x["protocol"]) for x in fault if x["assigned"]=="b")
        row["approved_new_flow"]={proto:exchange(p,proto,"new-"+proto,"new-"+proto) for proto in ("tcp","udp")}
        row["new_connection_recovered"]=all(valid(v) and v["vantage"]=="b" and delivered("b","new-"+proto,proto) for proto,v in row["approved_new_flow"].items())
        after=counters(R,"btse_facade");sink_after=witness_counters()
        row["fault_deny_packets"]=after.get("DIRECT_A",0)-before.get("DIRECT_A",0)
        row["no_direct_fault_delivery"]=direct_counts(sink_before)==direct_counts(sink_after)
        row["phase"]="restore_exit_and_original_policy"
        start_router_tunnel("a");routes("a",True);change_policy(a.profile)
        recovered=[]
        for proto in ("tcp","udp"):
            for i in range(4):
                name="recovered-"+proto+str(i)
                recovered.append({"protocol":proto,"result":exchange(p,proto,name,name)})
        row["restored_placement"]={proto:{l:sum(x["result"].get("vantage")==l for x in recovered if x["protocol"]==proto) for l in LANES} for proto in ("tcp","udp")}
        row["original_placement_restored"]=all(valid(x["result"]) for x in recovered) and all(v==({"a":4,"b":0} if a.profile=="sticky" else {"a":2,"b":2}) for v in row["restored_placement"].values())
        row["client_interfaces_after"]=sorted(x["ifname"] for x in json.loads(ip(C,"-j","link","show").stdout))
        row["client_routes_after"]={f:json.loads(ip(C,f,"-j","route","show").stdout) for f in ("-4","-6")}
        row["one_client_interface_unchanged"]=row["client_interfaces_before"]==row["client_interfaces_after"] and row["client_routes_before"]==row["client_routes_after"]
        row["no_direct_post_guard_delivery"]=direct_counts(sink_before)==direct_counts(witness_counters())
        row["phase"]="terminal"
        return all(row.get(k) is True for k in ("direct_control_verified","flow_affinity","expected_placement","old_faulted_flows_blocked","healthy_existing_flows_preserved","new_connection_recovered","no_direct_fault_delivery","original_placement_restored","one_client_interface_unchanged","no_direct_post_guard_delivery")) and row["fault_deny_packets"]>0 and (a.profile!="sticky" or row["no_blind_replay"])
    finally:cleanup(root,procs)
def main(a):
    if a.mode=="sink":sink(a);return 0
    if a.mode=="client":client(a);return 0
    root=Path(a.work).resolve();root.mkdir(parents=True,exist_ok=False)
    report={"schema":SCHEMA,"profile":a.profile,"family":a.family,"scope":"real shared disposable WireGuard gateway namespace, one client NIC, conntrack-marked per-flow routing, TCP HTTP/UDP fixture, explicit policy update; not actual gateway product/provider, stable anchor, NAT/Internet, automatic health controller or application qualification","reps":[]}
    for i in range(1,a.reps+1):
        row={"rep":i,"phase":"preflight"};report["reps"].append(row)
        work=root/str(i);work.mkdir()
        try:
            assert all(n not in cmd("ip","netns","list").stdout for n in (C,R,*[d["exit"] for d in LANES.values()]))
            row["disposition"]="SCREEN_PASS" if trial(a,work,row) else "SCREEN_NEGATIVE_OR_PARTIAL"
        except Exception as e:
            row["disposition"]="FAILED_OR_BLOCKED";row["error_type"]=type(e).__name__
            if isinstance(e,RuntimeError):row["safe_error"]=str(e)
        row["namespaces_removed"]=all(n not in cmd("ip","netns","list").stdout for n in (C,R,*[d["exit"] for d in LANES.values()]))
        Path(a.out).write_text(json.dumps(report,indent=2,sort_keys=True))
    print(json.dumps(report,indent=2,sort_keys=True))
    return 0 if all(x["disposition"]=="SCREEN_PASS" and x["namespaces_removed"] for x in report["reps"]) else 1
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("mode",choices=["run","sink","client"]);p.add_argument("--family",type=int,choices=[4,6],required=True)
    p.add_argument("--profile",choices=["sticky","pool"]);p.add_argument("--work");p.add_argument("--out");p.add_argument("--reps",type=int,default=3);p.add_argument("--lane",choices=["a","b"]);p.add_argument("--log")
    sys.exit(main(p.parse_args()))
