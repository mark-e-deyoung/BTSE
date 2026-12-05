#!/usr/bin/env python3
"""Native isolated Kubo range vs exact verified raw-block closure screening."""
import hashlib
import http.client
import itertools
import json
from pathlib import Path
import random
import statistics
import sys
import tempfile
import time
from urllib.parse import urlencode
from fcde_r2_kubo import Node, call, raw_cid, sha, BIN
from fcde_r3_screen import confined, emit, enc

OUT=Path("fcde-r3-results")
SIZE=2*1024*1024
LENGTH=4096
def loop_rx():
    for line in Path("/proc/net/dev").read_text().splitlines():
        if line.strip().startswith("lo:"):
            return int(line.split(":",1)[1].split()[0])
    raise AssertionError("namespace loopback counter absent")
def peer_stats(node,peer):
    # Only the consumer-initiated TCP connection to the sole permitted
    # publisher's swarm port is observed. Local Kubo API sockets are excluded.
    import re
    import subprocess
    data=subprocess.check_output(["ss","-tinH","state","established","( dport = :4001 )"],text=True)
    received=re.findall(r"\bbytes_received:(\d+)",data)
    acked=re.findall(r"\bbytes_acked:(\d+)",data)
    assert len(received)==len(acked)==1, data
    return int(received[0]),int(acked[0])
def links_of(node,cid):
    d=json.loads(node.cmd("dag","get",cid))
    return [x["Hash"]["/"] for x in d["Links"]]
def trial(root,pub,cid,big,leaves,chunk,offset,method,log):
    consumer=Node(root,2)
    try:
        consumer.start(log)
        assert not(set(leaves)&consumer.local())
        consumer.cmd("swarm","connect",f"/ip4/127.0.0.1/tcp/{pub.swarm}/p2p/{pub.peer}")
        peers=consumer.peers()
        assert len(peers)==1 and peers[0].endswith("/p2p/"+pub.peer),peers
        # Native DAG-PB links, independently checked against generated raw CID oracle.
        manifest=links_of(consumer,cid)
        assert manifest==leaves,(manifest,leaves)
        listed=set(leaves)&consumer.local()
        assert not listed,"DAG inspection pulled file payload"
        lo=offset//chunk;hi=(offset+LENGTH-1)//chunk
        expected=set(manifest[lo:hi+1])
        closure=(hi-lo+1)*chunk
        # Plan-only negative: cap one byte below exact raw closure, no request issued.
        budget=closure-1
        assert closure>budget
        assert not(set(leaves)&consumer.local())
        stats0=peer_stats(consumer,pub.peer)
        rx0=loop_rx();start=time.monotonic()
        if method=="range":
            sample=consumer.cmd("cat",f"--offset={offset}",f"--length={LENGTH}",cid)
        elif method=="blocks":
            verified=[]
            for link in manifest[lo:hi+1]:
                data=consumer.cmd("block","get",link)
                assert len(data)==chunk and raw_cid(data)==link
                verified.append(data)
            joined=b"".join(verified);relative=offset-lo*chunk
            sample=joined[relative:relative+LENGTH]
        else:raise AssertionError(method)
        elapsed=time.monotonic()-start
        assert sample==big[offset:offset+LENGTH]
        # Fixed settling window; no claim of indefinite completeness.
        time.sleep(.5)
        rx1=loop_rx();stats1=peer_stats(consumer,pub.peer)
        observed=set(leaves)&consumer.local()
        assert expected<=observed,(expected,observed)
        peer_in=None;peer_out=None
        if stats0 is not None and stats1 is not None:
            peer_in=stats1[0]-stats0[0];peer_out=stats1[1]-stats0[1]
            assert peer_in>=closure and peer_out>=0,(peer_in,peer_out,closure)
        assert rx1-rx0>=closure,(rx1,rx0,closure)
        # Independently inspect exact retained leaf count, not just output length.
        extra=len(observed-expected)
        result={"method":method,"chunk":chunk,"offset":offset,"sample_bytes":LENGTH,
                "file_bytes":len(big),"closure_bytes":closure,"retained_raw_bytes":len(observed)*chunk,
                "retained_chunks":len(observed),"needed_chunks":len(expected),"extra_chunks":extra,
                "retained_raw_amplification":len(observed)*chunk/LENGTH,
                "loopback_rx_delta":rx1-rx0,"tcp_peer_rx_delta":peer_in,"tcp_peer_acked_delta":peer_out,
                "seconds":elapsed,"sample_sha256":sha(sample),
                "closure_only":observed==expected}
        if method=="blocks":assert observed==expected,result
        return result
    finally:consumer.stop()
def main():
    confined()
    OUT.mkdir(exist_ok=True)
    version=call([BIN,"version","--all"]).decode().strip()
    print("KUBO_VERSION",version,flush=True)
    rows=[]
    with tempfile.TemporaryDirectory(prefix="fcde-r3-native-") as tmp:
        path=Path(tmp)
        with (OUT/"kubo-daemons.log").open("wb") as log:
            for seed,chunk in itertools.product((82641,82642),(65536,262144)):
                root=path/f"{seed}-{chunk}";root.mkdir()
                big=random.Random(seed).randbytes(SIZE)
                f=root/"fixture.bin";f.write_bytes(big)
                leaves=[raw_cid(big[i:i+chunk]) for i in range(0,len(big),chunk)]
                assert len(set(leaves))==SIZE//chunk
                pub=Node(root,1)
                try:
                    cid=pub.cmd("add","--quieter","--cid-version=1","--raw-leaves=true",f"--chunker=size-{chunk}",str(f)).decode().strip()
                    pub.start(log)
                    assert set(leaves)<=pub.local()
                    assert links_of(pub,cid)==leaves
                    offsets=[("first",100),("boundary",chunk-2048),("tail",SIZE-LENGTH)]
                    arms=list(itertools.product(offsets,("range","blocks")))
                    random.Random(seed+chunk).shuffle(arms)
                    for i,((position,offset),method) in enumerate(arms):
                        work=root/f"consumer-{i}";work.mkdir()
                        row=trial(work,pub,cid,big,leaves,chunk,offset,method,log)
                        row.update(seed=seed,position=position,root_cid=cid)
                        rows.append(row)
                        print("KUBO_TRIAL",json.dumps(row,sort_keys=True),flush=True)
                finally:pub.stop()
    assert len(rows)==24
    assert all(x["closure_only"] for x in rows if x["method"]=="blocks")
    summary={}
    for chunk,method in itertools.product((65536,262144),("range","blocks")):
        cells=[x for x in rows if x["chunk"]==chunk and x["method"]==method]
        summary[f"{chunk}/{method}"]={k:statistics.mean(x[k] for x in cells) for k in ("retained_raw_bytes","retained_raw_amplification","extra_chunks","loopback_rx_delta","seconds")}
        summary[f"{chunk}/{method}"]["closure_only_count"]=sum(x["closure_only"] for x in cells)
        summary[f"{chunk}/{method}"]["tcp_peer_rx_delta_mean"]=statistics.mean(x["tcp_peer_rx_delta"] for x in cells) if all(x["tcp_peer_rx_delta"] is not None for x in cells) else None
    (OUT/"kubo-cells.json").write_bytes(enc(rows)+b"\n")
    emit("kubo-network-witness",dict(version=version,arms=24,summary=summary,
         limits="native direct peer, shallow fixed chunk DAG; /proc/net/dev namespace loopback RX includes local RPC and transport overhead; ss TCP bytes_received/bytes_acked witness excludes local RPC but is stream accounting, not IP-wire bytes or hard budget; preflight cap check reference only; no DHT/IPNI/real providers"))
    print("FCDE_R3_KUBO_NETWORK_WITNESS_PASS",flush=True)
if __name__=="__main__":main()
