#!/usr/bin/env python3
"""Read-only, source-pinned operator/automation view of hosted R26 + Foundry.

No network listener, mutation, credential, authorization service or native
effect. The caller must supply a separately retained exact journal tail anchor.
JSON is the canonical view; text is merely a presentation of the same fields.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from rdte.r67.functional_trace import identities, upstream

SCHEMA="btse-r68-hosted-operator-status/v1"
MAX_BYTES=16384
MAX_JOURNAL_BYTES=1024*1024 # bounded original Foundry #352 historical corpus


class Refused(ValueError):
    pass


def require(ok,code):
    if not ok:
        raise Refused(code)


def owned_regular(path: Path,max_bytes: int=MAX_BYTES):
    require(path.is_absolute() and not path.is_symlink() and path.is_file(), "SOURCE_NOT_REGULAR")
    st=path.stat()
    require(0<st.st_size<=max_bytes<=MAX_JOURNAL_BYTES,"INPUT_BUDGET_REFUSED")
    return path.read_bytes()


def sha(raw: bytes)->str:
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    out={}
    for k,v in pairs:
        require(k not in out,"DUPLICATE_JSON_KEY")
        out[k]=v
    return out


def load_anchor(path: Path):
    try:
        raw=owned_regular(path)
        doc=json.loads(raw,object_pairs_hook=unique)
    except (ValueError,UnicodeError,RecursionError) as e:
        raise Refused("ANCHOR_JSON_REFUSED") from e
    require(type(doc) is dict and set(doc)=={"journal_id","records","tail_sha256","size_bytes"}
            and type(doc["journal_id"]) is str and
            type(doc["tail_sha256"]) is str and
            type(doc["records"]) is int and
            type(doc["size_bytes"]) is int,"ANCHOR_SHAPE_REFUSED")
    return doc


def read_status(binary: Path,state_dir: Path,manifest: Path,stage: Path,request: str,epoch: int):
    require(os.getenv("BTSE_R66_GENERATED_ONLY")=="1","SYNTHETIC_GUARD_REFUSED")
    require(binary.is_absolute() and binary.name=="btse-r66-control"
            and binary.is_file() and not binary.is_symlink(),"GO_BINARY_REFUSED")
    require(state_dir.is_absolute() and state_dir.is_dir() and not state_dir.is_symlink()
            and manifest.is_absolute() and stage.is_absolute(),"OWNED_ROOT_REFUSED")
    require(type(request) is str and 1<=len(request)<=50
            and all(c.isascii() and (c.islower() or c.isdigit() or c in "_-") for c in request)
            and type(epoch) is int and epoch>=1,"REQUEST_ID_REFUSED")
    cmd=[str(binary),"--op","status","--state-dir",str(state_dir),
         "--manifest",str(manifest),"--stage",str(stage),
         "--request",request,"--epoch",str(epoch)]
    cp=subprocess.run(cmd,capture_output=True,text=True,timeout=10)
    require(cp.returncode==0 and len(cp.stdout)<=4096 and len(cp.stderr)<=4096,
            "R26_STATUS_REFUSED")
    try:
        report=json.loads(cp.stdout,object_pairs_hook=unique)
    except (ValueError,UnicodeError,RecursionError) as e:
        raise Refused("R26_JSON_REFUSED") from e
    require(type(report) is dict and report.get("operation")=="status"
            and report.get("classification")=="HOSTED_SYNTHETIC_TASK_JOURNAL_NOT_NATIVE"
            and report.get("synthetic_only") is True
            and report.get("authority_admitted") is False
            and report.get("native_executed") is False
            and report.get("auto_retry_authorized") is False,"R26_SCOPE_REFUSED")
    require(report.get("state") in {"QUEUED","RUNNING","UNKNOWN","VERIFIED","CANCELLED","REVOKED"}
            and type(report.get("attempt")) is int,"R26_STATE_REFUSED")
    return report


def snapshot(binary: Path,state: Path,manifest: Path,stage: Path,
             journal: Path,anchor_file: Path,foundry: Path,work: str,attempt_label: str,
             request: str,epoch: int,*,source_sha=None)->dict:
    require(os.getenv("BTSE_R68_STATUS_VIEW")=="1","STATUS_VIEW_GUARD_REFUSED")
    task_path=state/"tasks.json"
    before_task=sha(owned_regular(task_path))
    before_journal=sha(owned_regular(journal,MAX_JOURNAL_BYTES))
    external_anchor=load_anchor(anchor_file)
    ev,_,jo=upstream(foundry)
    contexts=identities(work,attempt_label,ev,**({"source_sha":source_sha} if source_sha is not None else {}))
    r26=read_status(binary,state,manifest,stage,request,epoch)
    # Exact caller-held anchor, not just digest of untrusted archive.
    with jo.Journal.resume(journal,contexts,external_anchor) as store:
        report=store.project(time.monotonic_ns())
        timeline=store.timeline(limit=32)
        cursor=store.cursor()
    require(report.get("schema")=="foundry-operation-trace-projection/v1"
            and report.get("origin_attested") is False
            and report.get("effects_verified") is False
            and report.get("admission_inferred") is False
            and report.get("retry_authorized") is False,"FOUNDRY_PROJECTION_SCOPE_REFUSED")
    require(sha(owned_regular(task_path))==before_task
            and sha(owned_regular(journal,MAX_JOURNAL_BYTES))==before_journal,"SNAPSHOT_CONCURRENT_DRIFT")
    spans=report.get("streams")
    require(type(spans) is list and len(spans)==4,"TRACE_SPAN_SET_REFUSED")
    return {
        "schema":SCHEMA,
        "classification":"HOSTED_TWO_READ_ONLY_SNAPSHOTS_NOT_NATIVE",
        "logical_work_id":contexts[0]["operation_id"],
        "trace_id":contexts[0]["trace_id"],
        "attempt_id":contexts[0]["attempt_id"],
        "request_id":request,
        "task_state":r26["state"],
        "task_attempt":r26["attempt"],
        "task_verified_bytes":r26.get("verified_bytes",0),
        "task_digest":r26.get("digest",""),
        "last_retained_arrival":cursor["records"],
        "retained_anchor_sha256":cursor["tail_sha256"],
        "history_view":"HISTORICAL_ONLY",
        "spans":[{
            "component":s["component"],
            "role":s["role"],
            "continuity":s["continuity"],
            "last_sequence":s["last_sequence"],
            "reported_outcome":s.get("execution_outcome"),
            "heartbeat_freshness":s.get("heartbeat_freshness"),
            "progress_digest":s.get("progress_digest")
        } for s in spans],
        "history_entries":len(timeline["records"]),
        "history_more":timeline["has_more"],
        "native_admission":False,"hlib_grant_proven":False,
        "gateway_egress_proven":False,"native_effect_verified":False,
        "retry_authorized":False,"production_ready":False,
    }


def render(doc: dict,mode: str)->str:
    require(mode in ("json","text"),"PRESENTATION_REFUSED")
    if mode=="json":
        return json.dumps(doc,sort_keys=True,indent=2)+"\n"
    lines=[
        "BTSE HOSTED OBSERVATION — NOT NATIVE AUTHORITY",
        "Work: "+doc["logical_work_id"],
        "Request: "+doc["request_id"],
        "Task state: "+doc["task_state"],
        "Task attempt: "+str(doc["task_attempt"]),
        "Retained event arrivals: "+str(doc["last_retained_arrival"]),
        "Foundry historical (not fresh): "+doc["history_view"],
    ]
    for s in doc["spans"]:
        lines.append(s["component"]+" / "+s["role"]+" : "+
                     str(s["reported_outcome"] or "UNKNOWN")+"; "+
                     str(s["heartbeat_freshness"]))
    lines.append("Native admission: NOT PROVEN")
    return "\n".join(lines)+"\n"


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("control","state_dir","manifest","stage","journal","anchor","foundry"):
        p.add_argument("--"+name.replace("_","-"),type=Path,required=True)
    p.add_argument("--work",required=True)
    p.add_argument("--attempt-label",required=True)
    p.add_argument("--request",required=True)
    p.add_argument("--epoch",type=int,default=1)
    p.add_argument("--source-sha",default=None)
    p.add_argument("--format",choices=("json","text"),default="json")
    args=p.parse_args(argv)
    try:
        doc=snapshot(args.control,args.state_dir,args.manifest,args.stage,
                     args.journal,args.anchor,args.foundry,args.work,
                     args.attempt_label,args.request,args.epoch,source_sha=args.source_sha)
        sys.stdout.write(render(doc,args.format))
        return 0
    except (Refused,OSError,ValueError) as e:
        print("R68_STATUS_RECONCILIATION_REQUIRED",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
