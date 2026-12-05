#!/usr/bin/env python3
"""Real Kubo direct-peer generated-only partial retrieval; not public routing."""
import base64
import hashlib
import json
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
import tempfile
import time

OUT=Path("fcde-r2-results")
BIN=str(Path(sys.argv[1]).resolve())
CHUNK=262144
def sha(x):return hashlib.sha256(x).hexdigest()
def raw_cid(x):
    return "b"+base64.b32encode(b"\x01\x55\x12\x20"+hashlib.sha256(x).digest()).decode().lower().rstrip("=")
def call(args,env=None,timeout=35):
    p=subprocess.run(args,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if p.returncode:raise RuntimeError(f"{args[0]} {args[1:3]} rc={p.returncode} stderr={p.stderr[-3000:]!r}")
    return p.stdout
class Node:
    def __init__(self,root,idx):
        self.path=root/f"node{idx}";self.env=dict(os.environ,IPFS_PATH=str(self.path),IPFS_LOGGING="error")
        self.api=5000+idx;self.swarm=4000+idx;self.process=None
        self.cmd("init","--profile=server")
        cfg=self.path/"config"
        c=json.loads(cfg.read_text())
        self.peer=c["Identity"]["PeerID"]
        c["Bootstrap"]=[]
        c["Addresses"]["Swarm"]=[f"/ip4/127.0.0.1/tcp/{self.swarm}"]
        c["Addresses"]["API"]=f"/ip4/127.0.0.1/tcp/{self.api}"
        c["Addresses"]["Gateway"]=f"/ip4/127.0.0.1/tcp/{8080+idx}"
        c["Discovery"]["MDNS"]["Enabled"]=False
        c["Routing"]["Type"]="none"
        c["Swarm"]["DisableNatPortMap"]=True
        cfg.write_text(json.dumps(c))
        assert not json.loads(cfg.read_text())["Bootstrap"]
    def cmd(self,*args,timeout=35):
        return call([BIN,*args],self.env,timeout)
    def start(self,log):
        self.process=subprocess.Popen([BIN,"daemon"],env=self.env,stdout=log,stderr=log)
        deadline=time.monotonic()+25
        while time.monotonic()<deadline:
            if self.process.poll() is not None:raise RuntimeError(f"daemon rc={self.process.returncode}")
            try:
                with socket.create_connection(("127.0.0.1",self.api),timeout=.4):
                    self.cmd("id",timeout=4)
                    return
            except (OSError,RuntimeError,subprocess.TimeoutExpired):time.sleep(.2)
        raise RuntimeError("daemon readiness timeout")
    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:self.process.kill();self.process.wait()
    def local(self):
        return set(self.cmd("refs","local").decode().splitlines())
    def peers(self):
        return self.cmd("swarm","peers").decode().splitlines()
def main():
    assert {x["ifname"] for x in json.loads(call(["ip","-j","link","show"]))}=={"lo"}
    assert not json.loads(call(["ip","-j","route","show"]))
    assert not json.loads(call(["ip","-j","-6","route","show","default"]))
    version=call([BIN,"version","--all"]).decode().strip()
    print("KUBO_VERSION",version,flush=True)
    OUT.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="fcde-kubo-") as tmp:
        root=Path(tmp);fixture=root/"fixture";fixture.mkdir()
        big=random.Random(82631).randbytes(CHUNK*8)
        small=b"Generated public-domain fixture description\n"
        (fixture/"large.bin").write_bytes(big)
        (fixture/"description.txt").write_bytes(small)
        leaves=[raw_cid(big[i:i+CHUNK]) for i in range(0,len(big),CHUNK)]
        assert len(set(leaves))==8
        publisher=consumer=None
        logpath=OUT/"kubo-daemons.log"
        try:
            publisher=Node(root,1);consumer=Node(root,2)
            cid=publisher.cmd("add","--recursive","--quieter","--cid-version=1","--raw-leaves=true","--chunker=size-262144",str(fixture)).decode().strip()
            assert cid.startswith("b")
            with logpath.open("wb") as log:
                publisher.start(log);consumer.start(log)
                assert set(leaves)<=publisher.local(),"publisher raw chunk CIDs missing"
                pre=consumer.local()
                assert not(set(leaves)&pre),"consumer already has fixture"
                consumer.cmd("swarm","connect",f"/ip4/127.0.0.1/tcp/{publisher.swarm}/p2p/{publisher.peer}")
                peerlist=consumer.peers()
                assert peerlist and all("/ip4/127.0.0.1/" in p and p.endswith("/p2p/"+publisher.peer) for p in peerlist),peerlist
                listing=consumer.cmd("ls",cid).decode()
                assert "large.bin" in listing and "description.txt" in listing,listing
                listed=consumer.local()
                start=CHUNK*3+100;length=4096
                sample=consumer.cmd("cat",f"--offset={start}",f"--length={length}",f"/ipfs/{cid}/large.bin")
                assert sample==big[start:start+length]
                # Wait briefly for local block persistence, then independently witness raw CIDs.
                deadline=time.monotonic()+3
                after=consumer.local()
                while leaves[3] not in after and time.monotonic()<deadline:
                    time.sleep(.1);after=consumer.local()
                assert leaves[3] in after,"expected raw chunk not retained"
                desc=consumer.cmd("cat",f"/ipfs/{cid}/description.txt")
                assert desc==small
                before_full=consumer.local()
                recovered=consumer.cmd("cat",f"/ipfs/{cid}/large.bin")
                assert recovered==big
                deadline=time.monotonic()+3
                final=consumer.local()
                while not set(leaves)<=final and time.monotonic()<deadline:
                    time.sleep(.1);final=consumer.local()
                assert set(leaves)<=final
                # A range request returning 4 KiB is not proof of 4 KiB on wire.
                counts={name:len(set(leaves)&local) for name,local in
                        [("before",pre),("after_manifest",listed),("after_sample",after),("before_full",before_full),("after_full",final)]}
                result={"version":version,"root_cid":cid,"manifest_listing":listing.splitlines(),
                        "file_bytes":len(big),"requested_offset":start,"requested_bytes":length,
                        "sample_sha256":sha(sample),"whole_sha256":sha(recovered),
                        "raw_chunk_bytes":CHUNK,"raw_chunk_counts":counts,
                        "raw_chunk_payload_after_sample":counts["after_sample"]*CHUNK,
                        "partial_leaf_retrieval":counts["after_sample"]<8,
                        "local_peer_count":len(peerlist),"network_interfaces":["lo"],
                        "limits":"direct connected peer, routing none; no DHT, IPNI, keyword search, wire-byte measurement, public swarm, or production safety qualification"}
                (OUT/"kubo.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
                print("KUBO_RESULT",json.dumps(result,sort_keys=True),flush=True)
                print("FCDE_R2_KUBO_PASS",flush=True)
        except Exception:
            if logpath.exists():print(logpath.read_text(errors="replace")[-8000:],flush=True)
            raise
        finally:
            if consumer:consumer.stop()
            if publisher:publisher.stop()
if __name__=="__main__":main()
