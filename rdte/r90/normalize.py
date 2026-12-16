"""Canonical Docker load archive for this locally built, generated-only Linux image."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile

def check(ok):
    if not ok:
        raise ValueError("unexpected build input")

def digest(data):
    return hashlib.sha256(data).hexdigest()

def encode(value):
    return json.dumps(value,sort_keys=True,separators=(",",":")).encode()

def add(t,name,data):
    info=tarfile.TarInfo(name)
    info.size=len(data)
    t.addfile(info,io.BytesIO(data))

def normalize(src,dst,base_id,revision):
    with tarfile.open(src) as original, tarfile.open(dst,"w") as out:
        manifest,=json.load(original.extractfile("manifest.json"))
        conf=json.load(original.extractfile(manifest["Config"]))
        check(conf["architecture"]=="amd64" and conf["os"]=="linux")
        cfg=conf["config"]
        check(cfg["Labels"]["org.opencontainers.image.revision"]==revision)
        check(cfg["User"]=="10001:10001" and cfg["WorkingDir"]=="/opt/btse")
        old=conf["rootfs"]["diff_ids"]
        check(len(old)==len(manifest["Layers"]) and old[0]==base_id and len(old)>1)
        ids=[]
        paths=[]
        for i,name in enumerate(manifest["Layers"]):
            raw=original.extractfile(name).read()
            if raw.startswith(b"\x1f\x8b"):
                raw=gzip.decompress(raw)
            check("sha256:"+digest(raw)==old[i])
            if i:
                buf=io.BytesIO()
                with tarfile.open(fileobj=io.BytesIO(raw)) as layer, tarfile.open(fileobj=buf,mode="w") as clean:
                    for m in sorted(layer.getmembers(),key=lambda x:x.name):
                        check(not m.name.startswith("/") and ".." not in Path(m.name).parts)
                        check(m.isdir() or m.isfile() or m.issym() or m.islnk())
                        check(not any(k.startswith("SCHILY.xattr.") for k in m.pax_headers))
                        data=layer.extractfile(m) if m.isfile() else None
                        m.mtime=0
                        m.uname=m.gname=""
                        m.pax_headers={}
                        clean.addfile(m,data)
                raw=buf.getvalue()
            h=digest(raw)
            ids.append("sha256:"+h)
            paths.append(h+"/layer.tar")
            add(out,paths[-1],raw)
        config=encode(dict(architecture="amd64",os="linux",config=cfg,
                           rootfs=dict(type="layers",diff_ids=ids)))
        key=digest(config)
        add(out,key+".json",config)
        add(out,"manifest.json",encode([dict(Config=key+".json",RepoTags=["btse-r89:local"],Layers=paths)]))
        print("sha256:"+key)

if __name__=="__main__":
    normalize(*sys.argv[1:])
