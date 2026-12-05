"""R21: use the actual R20 native fixture, not a second peer engine."""
import os, sys, json, time, subprocess, unittest
from pathlib import Path
from urllib.request import Request, urlopen

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"bce_preview"))
import test_preview as r20

def http(url, body=None):
    if body is not None:
        request=Request(url,data=body,headers={"Content-Type":"application/json","Connection":"close"})
    else:
        request=Request(url)
    with urlopen(request,timeout=45) as response:
        return response.read()

def compose(t,service,full=True):
    bm=os.environ["R21_BITMAGNET_URL"]
    if bm!="http://bitmagnet:3333":
        raise RuntimeError("only disposable Bitmagnet service allowed")
    # Explicitly witness no IPv4 default route in the internal Docker network.
    routes=Path("/proc/net/route").read_text().splitlines()[1:]
    t.assertFalse(any(row.split()[1]=="00000000" for row in routes))
    ipv6=Path("/proc/net/ipv6_route")
    if ipv6.exists():
        t.assertFalse(any(row.split()[0]=="0"*32 and row.split()[1]=="00"
                          and row.split()[-1]!="lo" for row in ipv6.read_text().splitlines()))
    end=time.monotonic()+120
    while True:
        try:
            version=json.loads(http(bm+"/graphql",b'{"query":"query { version }"}'))["data"]["version"]
            if version=="v0.10.0":break
        except Exception:
            pass
        if time.monotonic()>end:raise RuntimeError("Bitmagnet readiness deadline")
        time.sleep(2)
    m=service.m
    item={"source":"r21-generated-only","infoHash":m["target"],"name":"R21 GENERATED TEST FIXTURE",
          "size":sum(r20.SIZES)}
    reply=http(bm+"/import",(json.dumps(item)+"\n").encode()).decode()
    t.assertIn("1 items imported",reply)
    t.assertIn("import complete",reply)
    t.assertEqual(service.calls,0)
    # The upstream importer intentionally has no file-list projection.
    # Go observes the actual native empty listing, not a mocked GraphQL service.
    with r20.serve(r20.handler(service)) as endpoint:
        env=dict(os.environ,R21_BTSE_URL=endpoint,R21_TARGET=m["target"],
                 R21_MANIFEST_SHA256=m["manifest_sha256"])
        result=subprocess.run(["/work/bin/bce-compose.test","-test.v","-test.run","^TestR21Composed$"],
                              env=env,timeout=90,check=False)
        t.assertEqual(result.returncode,0)
        t.assertEqual(service.calls,1)
        t.assertEqual(len(service.samples),1)
        r20.emit("COMPOSE",bitmagnet_version=version,imported=1,actual_go_consumer=True,
                 actual_peer=True,fetches=service.calls,scope="generated-only",
                 internal_network=True,no_default_route=True)
    # Reuse R20 native seed and magnet lifecycle, with actual Go consumer as exercise.
r20.exercise=compose
if __name__=="__main__":
    unittest.main(module=r20,argv=[sys.argv[0],"Native"])
