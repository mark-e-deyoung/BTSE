"""Observe import compatibility of only the verified generated R51 fixture.

Run on the isolated disposable public qualification runner. Never run the image,
publish it, contact a registry, modify a native appliance or grant admission.
"""
import argparse
import json
from pathlib import Path
import subprocess
import project_transport as p
import verify_capsule as v

def docker(*args):
    return subprocess.run(["docker",*args],capture_output=True,text=True,timeout=90,check=False)

def inspect(ref):
    r=docker("image","inspect",ref)
    if r.returncode==0:
        rows=json.loads(r.stdout)
        v.require(len(rows)==1,"inspect cardinality")
        return rows[0]
    v.require("No such image" in r.stderr or "No such object" in r.stderr,
              "inspect unavailable, not absence")
    return None

def identity_matches(row, config):
    if row is None:
        return False
    actual=row["Config"]
    expected=config["config"]
    return (row["Id"]==v.IMAGE and row["Architecture"]=="amd64" and row["Os"]=="linux"
            and row["RootFS"]["Layers"]==[v.LAYER]
            and all(actual.get(k)==expected[k] for k in ("User","Env","Entrypoint","WorkingDir","Labels"))
            and not actual.get("ExposedPorts") and not actual.get("Volumes"))

def observe(path, root):
    raw=path.read_bytes()
    views,proof,parent=p.project(raw)
    _,original,_=v.verify(raw)
    config=v.parse(parent[v.path_of(v.IMAGE)])
    v.require(docker("info","--format","{{.ServerVersion}}").returncode==0,"Docker unavailable")
    version=docker("version","--format","{{.Server.Version}}")
    v.require(version.returncode==0,"Docker version unavailable")
    v.require(inspect(v.IMAGE) is None and inspect(p.TAG) is None,"fresh image scope required")
    root.mkdir(mode=0o700,exist_ok=False)
    report={"schema":"btse-r56-hosted-import/v1","classification":"HOSTED_IMPORT_NOT_ADMITTED",
            "source_sha":v.SOURCE,"parent_zip_sha256":v.ZIP_SHA,
            "image_id":v.IMAGE,"diff_id":v.LAYER,"docker_server_version":version.stdout.strip(),
            "image_executed":False,"native_truenas_executed":False,"provider_admitted":False,
            "registry_published":False,"production_ready":False,"rows":[]}
    try:
        for name,archive in (("original_docker_save",original),("strict_oci",views["strict_oci"]),
                             ("closed_docker",views["closed_docker"])):
            v.require(inspect(v.IMAGE) is None and inspect(p.TAG) is None,"previous image not retired")
            row={"format":name,"archive_sha256":v.sha(archive),"import_exit":None,
                 "imported":False,"identity_verified":False,"cleanup":False}
            archive_path=root/"import.tar"
            archive_path.write_bytes(archive)
            try:
                result=docker("load","-i",str(archive_path))
                row["import_exit"]=result.returncode
                row["imported"]=result.returncode==0
                found=inspect(v.IMAGE)
                tag=inspect(p.TAG)
                row["identity_verified"]=identity_matches(found,config)
                if tag is not None:
                    v.require(tag["Id"]==v.IMAGE,"unexpected tag identity")
                row["tag_matches"]=tag is not None and tag["Id"]==v.IMAGE
            finally:
                # Remove only the fixed verified image identity from this fresh runner.
                tag=inspect(p.TAG)
                if tag is not None and tag["Id"]==v.IMAGE:
                    docker("image","rm",p.TAG)
                if inspect(v.IMAGE) is not None:
                    docker("image","rm",v.IMAGE)
                row["cleanup"]=inspect(v.IMAGE) is None and inspect(p.TAG) is None
                archive_path.unlink()
                report["rows"].append(row)
            v.require(row["cleanup"],"image cleanup failed")
    finally:
        (root/"import.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        (root/"projection.json").write_text(json.dumps(proof,indent=2,sort_keys=True)+"\n")
        print(json.dumps(report,sort_keys=True))
    by_format={r["format"]:r for r in report["rows"]}
    v.require(len(by_format)==3 and all(r["cleanup"] for r in report["rows"]),"incomplete comparison")
    for kind in ("original_docker_save","closed_docker"):
        row=by_format[kind]
        v.require(row["imported"] and row["identity_verified"] and row["tag_matches"],
                  "required Docker import failed")
    strict=by_format["strict_oci"]
    v.require(not strict["imported"] or strict["identity_verified"],"OCI imported wrong identity")
    v.require(v.sha(path.read_bytes())==v.ZIP_SHA,"parent changed")

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive",type=Path)
    parser.add_argument("--out",type=Path,required=True)
    args=parser.parse_args()
    observe(args.archive,args.out)
