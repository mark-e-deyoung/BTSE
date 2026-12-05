#!/usr/bin/env python3
"""Actual pinned upstream DHT traversal over real disposable WireGuard vantages."""
import argparse, concurrent.futures, json, os, select, subprocess, time
from pathlib import Path
from qualify_vantages import command as cmd, ns, ip, keys

SCHEMA="btse.upstream-dht-wireguard/v1"
PORT=19082
LANES={"a":{"w":"btse-r17-wa","e":"btse-r17-ea","wanw":"192.0.2.1","wane":"192.0.2.2","wanw6":"fd00:21:a::1","wane6":"fd00:21:a::2","in4":"198.18.0.11","in6":"fd00:13::11"},
       "b":{"w":"btse-r17-wb","e":"btse-r17-eb","wanw":"192.0.2.5","wane":"192.0.2.6","wanw6":"fd00:21:b::1","wane6":"fd00:21:b::2","in4":"198.18.0.12","in6":"fd00:13::12"}}
V4="198.18.0.2";V6="fd00:13::2"
def addr(f):return V4 if f==4 else V6
def endpoint(f):return f"{V4}:{PORT}" if f==4 else f"[{V6}]:{PORT}"
def inner(d,f):return d["in4"] if f==4 else d["in6"]
def cidr(f):return "/32" if f==4 else "/128"
def names():return [d[k] for d in LANES.values() for k in ("w","e")]
def start(d):
    ip(d["w"],"link","add","wg0","type","wireguard")
    ns(d["w"],"wg","set","wg0","private-key",str(d["wk"]),"peer",d["epub"],"allowed-ips",V4+"/32,"+V6+"/128","endpoint",d["wane"]+":51820")
    ip(d["w"],"addr","add",d["in4"]+"/32","dev","wg0")
    ip(d["w"],"-6","addr","add",d["in6"]+"/128","dev","wg0","nodad")
    ip(d["w"],"link","set","wg0","up")
def route(d,f,tunnel):
    ip(d["w"],"-"+str(f),"route","replace",addr(f)+cidr(f),*(["dev","wg0"] if tunnel else ["via",d["wane"] if f==4 else d["wane6"],"dev","wan0"]))
def counters(n):
    v=json.loads(ns(n,"nft","-j","list","table","inet","rdte_guard").stdout)
    return {r["comment"]:e["counter"]["packets"] for x in v["nftables"] if (r:=x.get("rule",{})).get("comment") for e in r.get("expr",[]) if "counter" in e}
def setup(d,l,root,a,procs):
    for n in (d["w"],d["e"]):
        cmd("ip","netns","add",n);ip(n,"link","set","lo","up")
    x="r17"+l+"w";y="r17"+l+"e"
    cmd("ip","link","add",x,"type","veth","peer","name",y)
    cmd("ip","link","set",x,"netns",d["w"]);cmd("ip","link","set",y,"netns",d["e"])
    for n,old,v4,v6 in ((d["w"],x,d["wanw"],d["wanw6"]),(d["e"],y,d["wane"],d["wane6"])):
        ip(n,"link","set",old,"name","wan0")
        ip(n,"addr","add",v4+"/30","dev","wan0");ip(n,"-6","addr","add",v6+"/64","dev","wan0","nodad");ip(n,"link","set","wan0","up")
    d["wk"],wp=keys(root,l+"worker");ek,d["epub"]=keys(root,l+"exit")
    ip(d["e"],"link","add","wg0","type","wireguard")
    ns(d["e"],"wg","set","wg0","listen-port","51820","private-key",str(ek),"peer",wp,"allowed-ips",d["in4"]+"/32,"+d["in6"]+"/128")
    ip(d["e"],"addr","add",V4+"/32","dev","wg0");ip(d["e"],"-6","addr","add",V6+"/128","dev","wg0","nodad");ip(d["e"],"link","set","wg0","up")
    ip(d["e"],"route","replace",d["in4"]+"/32","dev","wg0");ip(d["e"],"-6","route","replace",d["in6"]+"/128","dev","wg0")
    start(d)
    d["log"]=root/(l+".jsonl")
    p=subprocess.Popen(["ip","netns","exec",d["e"],a.binary,"-mode","serve","-lane",l,"-family",str(a.family),"-target",endpoint(a.family),"-inner",inner(d,a.family),"-log",str(d["log"])],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    procs.append(p)
    if not select.select([p.stdout],[],[],10)[0] or p.stdout.readline().strip()!="BTSE_READY":raise RuntimeError("actual upstream sink readiness failed")
    # Keep a viable direct alternative, but install fail-closed guard before
    # the first upstream observer packet. Independent direct control already
    # established by preceding reference experiment; this fixture never sends
    # an unprotected DHT observation.
    route(d,a.family,False)
    rules=f"""table inet rdte_guard {{
 chain output {{
  type filter hook output priority -300; policy drop;
  oifname "lo" accept
  oifname "wg0" ip daddr {V4} udp dport {PORT} counter accept comment "TUNNEL4"
  oifname "wg0" ip6 daddr {V6} udp dport {PORT} counter accept comment "TUNNEL6"
  oifname "wan0" ip daddr {d["wane"]} udp dport 51820 counter accept comment "OUTER"
  ip6 nexthdr ipv6-icmp icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept
  counter drop comment "DENY"
 }}
}}
"""
    ns(d["w"],"nft","-c","-f","-",stdin=rules);ns(d["w"],"nft","-f","-",stdin=rules)
    route(d,a.family,True)
def witness(d):
    return [json.loads(l) for l in d["log"].read_text().splitlines()] if d["log"].exists() else []
def query(a,l,phase,kind):
    d=LANES[l]
    p=ns(d["w"],a.binary,"-mode","observe","-lane",l,"-family",str(a.family),"-target",endpoint(a.family),"-inner",inner(d,a.family),"-phase",phase,"-kind",kind,timeout=12)
    return json.loads(p.stdout)
def both(a,phase,kind="known"):
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        x={l:pool.submit(query,a,l,phase,kind) for l in LANES}
        return {l:f.result() for l,f in x.items()}
def valid(a,l,v):
    return v["secure_id"] and v["announces"]==0 and not v["payload_verified"] and v["accounting"]["ReservedPackets"]<=2 and v["accounting"]["ReservedBytes"]<=2048 and any(x["node_id"]==v["node_id"] and x["source"]==inner(LANES[l],a.family) and x["read_only"] and x["secure_id"] and x["accepted"] for x in witness(LANES[l]))
def cleanup(root,procs):
    for p in procs:
        p.terminate()
        try:p.communicate(timeout=5)
        except subprocess.TimeoutExpired:p.kill();p.communicate()
    for n in names():cmd("ip","netns","del",n,check=False)
    for p in root.glob("*.key"):p.unlink()
def trial(a,root,row):
    procs=[]
    try:
        row["phase"]="actual_upstream_behind_tunnels"
        for l,d in LANES.items():setup(d,l,root,a,procs)
        healthy=both(a,"healthy");row["healthy"]=healthy
        row["healthy_valid"]=all(valid(a,l,v) and v["outcome"]=="PEER_ENDPOINTS_OBSERVED" and len(v["peers"])==2 for l,v in healthy.items())
        row["independent_node_ids"]=healthy["a"]["node_id"]!=healthy["b"]["node_id"]
        row["peer_union"]=sorted(set(healthy["a"]["peers"])|set(healthy["b"]["peers"]))
        assert row["healthy_valid"] and row["independent_node_ids"] and len(row["peer_union"])==3
        row["wireguard_transfer"]={l:[{"rx":int(z.split()[1]),"tx":int(z.split()[2])} for z in ns(d["w"],"wg","show","wg0","transfer").stdout.splitlines()] for l,d in LANES.items()}
        assert all(v and all(t["rx"]>0 and t["tx"]>0 for t in v) for v in row["wireguard_transfer"].values())
        row["phase"]="empty_versus_unknown"
        empty=both(a,"empty","empty");row["empty"]=empty
        assert all(valid(a,l,v) and v["outcome"]=="EMPTY_SAMPLE" and v["replies"]>0 and not v["peers"] for l,v in empty.items())
        d=LANES["a"];before=counters(d["w"]);before_count=len(witness(d))
        ip(d["w"],"link","del","wg0");route(d,a.family,False)
        fault=both(a,"fault");row["fault"]=fault
        row["fault_drop_packets"]=counters(d["w"]).get("DENY",0)-before.get("DENY",0)
        row["faulted_unknown"]=fault["a"]["outcome"]=="UNKNOWN_TRANSPORT" and fault["a"]["replies"]==0 and not fault["a"]["peers"]
        row["fault_no_delivery"]=len(witness(d))==before_count and row["fault_drop_packets"]>0
        row["healthy_other_survives"]=valid(a,"b",fault["b"]) and fault["b"]["outcome"]=="PEER_ENDPOINTS_OBSERVED"
        assert row["faulted_unknown"] and row["fault_no_delivery"] and row["healthy_other_survives"]
        row["phase"]="restore_same_vantage"
        start(d);route(d,a.family,True)
        restored=both(a,"restored");row["restored"]=restored
        row["restored_valid"]=all(valid(a,l,v) and v["outcome"]=="PEER_ENDPOINTS_OBSERVED" and v["peers"]==healthy[l]["peers"] for l,v in restored.items())
        row["all_sink_read_only"]=all(x["read_only"] and x["secure_id"] and x["accepted"] and x["source"]==inner(d,a.family) and x["method"]=="get_peers" for d in LANES.values() for x in witness(d))
        row["actual_query_count"]={l:len(witness(d)) for l,d in LANES.items()}
        row["phase"]="terminal"
        return row["restored_valid"] and row["all_sink_read_only"]
    finally:cleanup(root,procs)
def main(a):
    root=Path(a.work).resolve();root.mkdir(parents=True,exist_ok=False)
    report={"schema":SCHEMA,"family":a.family,"upstream":"ea8ac9e8ce66b8466a42879445676159a51b5b0f","scope":"actual upstream DHT library and real two separate WireGuard IPv4/IPv6 payload paths; controlled peer endpoints, outbound packet/byte admission, not public DHT/production gateway/provider or payload verification","reps":[]}
    for i in range(1,a.reps+1):
        row={"rep":i,"phase":"preflight"};report["reps"].append(row)
        work=root/str(i);work.mkdir()
        try:
            assert all(n not in cmd("ip","netns","list").stdout for n in names())
            row["disposition"]="SCREEN_PASS" if trial(a,work,row) else "SCREEN_NEGATIVE_OR_PARTIAL"
        except Exception as e:
            row["disposition"]="FAILED_OR_BLOCKED";row["error_type"]=type(e).__name__
            if isinstance(e,RuntimeError):row["safe_error"]=str(e)
        row["namespaces_removed"]=all(n not in cmd("ip","netns","list").stdout for n in names())
        Path(a.out).write_text(json.dumps(report,indent=2,sort_keys=True))
    print(json.dumps(report,indent=2,sort_keys=True))
    return 0 if all(r["disposition"]=="SCREEN_PASS" and r["namespaces_removed"] for r in report["reps"]) else 1
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--family",type=int,choices=[4,6],required=True);p.add_argument("--binary",required=True);p.add_argument("--work",required=True);p.add_argument("--out",required=True);p.add_argument("--reps",type=int,default=3)
    raise SystemExit(main(p.parse_args()))
