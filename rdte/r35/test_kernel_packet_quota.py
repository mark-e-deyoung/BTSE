"""R35 generated-only Linux packet-quota feasibility, NOT BTSE production wire accounting.

Run only as disposable root in a freshly unshared network namespace with only lo.
No external peer, port forwarding, gateway change or host firewall mutation.
nftables packet quota can be exceeded by a packet; it does not prove a precise
full TCP/link-layer end-to-end hard budget or authenticated BitTorrent scope.
"""
import json
import re
import socket
import subprocess
import threading
import time

def run(*args, input=None):
    cmd=subprocess.run(args,input=input,text=True,capture_output=True,timeout=10)
    if cmd.returncode:
        raise RuntimeError(f"command {args[0]} failed: {cmd.returncode} {cmd.stderr[:400]}")
    return cmd.stdout

def lo_rx():
    raw=json.loads(run("ip","-s","-j","link","show","dev","lo"))
    assert len(raw)==1 and raw[0]["ifname"]=="lo"
    stats=raw[0].get("stats64") or raw[0].get("stats")
    assert stats is not None, "no independently observed kernel interface counters"
    return int(stats["rx"]["bytes"])

def rules(port,limit):
    return f"""table inet btse_r35 {{
 quota recv_budget {{ until {limit} bytes }}
 chain input {{
  type filter hook input priority filter; policy accept;
  iifname "lo" tcp sport {port} quota name "recv_budget" accept
  iifname "lo" tcp sport {port} counter drop
 }}
}}
"""

def quota_used():
    out=run("nft","list","quota","inet","btse_r35","recv_budget")
    m=re.search(r"used\s+(\d+)\s+(bytes|kbytes|mbytes|gbytes)",out)
    if not m:raise AssertionError("unreadable named kernel quota: "+out)
    multipliers={"bytes":1,"kbytes":1024,"mbytes":1024**2,"gbytes":1024**3}
    return int(m.group(1))*multipliers[m.group(2)],m.group(2)=="bytes"

def drops():
    out=run("nft","list","chain","inet","btse_r35","input")
    m=re.search(r"counter packets\s+(\d+)\s+bytes\s+(\d+)\s+drop",out)
    if not m:raise AssertionError("packet counter absent: "+out)
    return int(m.group(1)),int(m.group(2))

def arm(label,limit,payload):
    # Each arm is an independently initialized named quota, not a warm reuse.
    try: run("nft","delete","table","inet","btse_r35")
    except RuntimeError: pass
    server=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    server.bind(("127.0.0.1",0));server.listen(1)
    port=server.getsockname()[1]
    run("nft","-f","-",input=rules(port,limit))
    before=lo_rx()
    signal={"error":None}
    def send():
        try:
            server.settimeout(3)
            peer,_=server.accept()
            with peer:
                peer.settimeout(2)
                peer.sendall(b"x"*payload)
        except (OSError,TimeoutError) as err:
            signal["error"]=type(err).__name__
        finally:
            server.close()
    thread=threading.Thread(target=send,daemon=True);thread.start()
    client=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    received=0;timeout=False
    try:
        client.settimeout(2)
        client.connect(("127.0.0.1",port))
        while True:
            try: part=client.recv(16384)
            except socket.timeout:
                timeout=True;break
            if not part:break
            received+=len(part)
    finally:
        client.close()
    thread.join(timeout=3)
    after=lo_rx()
    used,quota_exact=quota_used();dropped,dropped_bytes=drops()
    assert after>before, "no kernel interface witness"
    if label=="under":
        assert received==payload and dropped==0,("under-budget denied",received,dropped)
    else:
        assert 0<=received<payload and dropped>0 and timeout,("overbudget not fenced",received,dropped,timeout)
    print("R35_PACKET_QUOTA "+json.dumps({
       "arm":label,"limit_packet_bytes":limit,"generated_sent_bytes":payload,
       "received_app_bytes":received,"quota_used_display_bytes":used,"quota_used_display_exact":quota_exact,
       "kernel_drop_packets":dropped,"kernel_drop_bytes":dropped_bytes,
       "lo_rx_delta_bytes_both_directions":after-before,"timeout":timeout,
       "host_affected":False,"external_peers":False,
       "full_tcp_wire_budget_qualified":False,
    },sort_keys=True),flush=True)

if __name__=="__main__":
    # No non-loopback interface or outside route is admitted in the temporary netns.
    devices=json.loads(run("ip","-j","link","show"))
    assert [x["ifname"] for x in devices]==["lo"],"namespace has extra interfaces"
    arm("under",1<<20,4096)
    arm("over",8192,65536)
    arm("over",32768,524288)
    arm("under",1<<20,4096)
