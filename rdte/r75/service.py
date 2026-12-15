"""R75 generated-only persistent control CLI over existing R26 and R72.

No new queue state machine: enrollment metadata binds immutable fixture/source;
R26 owns queued/running/verified/cancelled/unknown. No real HLIB grant or egress.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import argparse
import hashlib
import json
from pathlib import Path
import sys
from rdte.r67.functional_trace import require, run_go, Refused
from rdte.r68.status import snapshot
from rdte.r72.batch import run_task
from rdte.r72.common import ATTEMPT, TASKS, MODES, gate, policy, mode_for
from rdte.r75.custody import (LOCK, PROTOCOL, SCHEMA, owner_lease, validate_lease,
    validate_enrollment, write_once, write_json, load_json, syncdir,
    retired_binding, canonical, present, publish)

def go(root,task,control,command,*,attempt=0,success=True):
    own=root/task
    return run_go(control,own/"state",own/"manifest.json",own/"work"/"staging",
                  command,attempt=attempt,success=success,request=task)

def admit(root,task,control,source,*,lease_fd=None):
    gate(root,source)
    mode = mode_for(task)
    with (owner_lease(root) if lease_fd is None else nullcontext(lease_fd)) as fd:
        validate_lease(root,fd)
        own=root/task
        if own.exists() or own.is_symlink():
            validate_enrollment(root,task,source)
            row=go(root,task,control,"status")
            return {"task":task,"state":row["state"],"attempt":row["attempt"],
                    "idempotent":True,"native_admission":False}
        own.mkdir(mode=0o700);syncdir(root)
        for p in (own/"state",own/"work"):p.mkdir(mode=0o700)
        from rdte.r65.test_full_transfer import fixture_files, manifest
        spec,_,_=manifest(fixture_files())
        raw=(json.dumps(spec,sort_keys=True)+"\n").encode()
        write_once(own/"manifest.json",raw)
        receipt=go(root,task,control,"prepare")
        require(receipt["state"]=="QUEUED" and receipt["attempt"]==0,"ADMISSION_DRIFT")
        write_json(own/"admission-receipt.json",receipt)
        write_json(own/"enrollment.json",{"schema":SCHEMA,"source":source,
            "task":task,"mode":mode,"manifest_sha256":hashlib.sha256(raw).hexdigest(),
            "admission_sha256":hashlib.sha256((own/"admission-receipt.json").read_bytes()).hexdigest(),
            "lease_protocol":PROTOCOL})
        return {"task":task,"state":"QUEUED","attempt":0,"idempotent":False,
                "native_admission":False}

def status(root,task,foundry,control,source):
    gate(root,source);validate_enrollment(root,task,source)
    own=root/task
    row=go(root,task,control,"status")
    result={"task":task,"state":row["state"],"attempt":row["attempt"],
            "verified_bytes":row["verified_bytes"],"digest":row.get("digest",""),
            "history":"UNRECONCILED_OR_NOT_STARTED","worker_liveness":"UNKNOWN",
            "retry_authorized":False,"native_admission":False}
    if (own/"anchor.json").is_file() and (own/"foundry.jsonl").is_file():
        view=snapshot(control,own/"state",own/"manifest.json",own/"work"/"staging",
            own/"foundry.jsonl",own/"anchor.json",foundry,task,ATTEMPT,task,1,source_sha=source)
        require(view["task_state"]==result["state"],"STATE_READBACK_DRIFT")
        result["history"]=view["history_view"]
        result["canonical_snapshot"]=view
    return result

def dispatch(root,foundry,control,source,task=None,heartbeat=1):
    gate(root,source);policy(heartbeat)
    with owner_lease(root) as fd:
        require(task is None or task in MODES,"TASK_NOT_ENROLLED")
        names=[]
        for name,_ in TASKS:
            if task is not None and name!=task:continue
            if not (root/name).exists():
                require(task is None,"TASK_NOT_ENROLLED");continue
            validate_enrollment(root,name,source)
            row=go(root,name,control,"status")
            if row["state"]=="QUEUED":names.append(name)
        if task is not None:require(len(names)==1,"TASK_NOT_QUEUED")
        names=names[:2] # one bounded wave; call again for remaining work
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures=[pool.submit(run_task,root,name,foundry,control,source,heartbeat,
                                 enrolled=True,lease_fd=fd) for name in names]
            rows=[f.result() for f in futures]
        return {"dispatched":len(rows),"tasks":rows,"native_admission":False,
                "retry_authorized":False}

def recover(root,task,control,source):
    gate(root,source)
    with owner_lease(root) as fd:
        validate_enrollment(root,task,source)
        row=go(root,task,control,"status")
        require(row["state"] in ("RUNNING","UNKNOWN"),"NO_RUNNING_CLAIM_TO_RECONCILE")
        own=root/task
        require(row["attempt"]==1 and row["verified_bytes"]==0 and not row.get("digest"),
                "RECOVERY_STATE_DRIFT")
        receipt,pending=own/"recovery.json",own/"recovery.pending"
        if present(own/"worker-binding.pending"):
            require(row["state"]=="RUNNING" and not present(receipt) and not present(pending),
                    "PUBLICATION_CONFLICT")
        binding=retired_binding(root,task,source,row["attempt"],fd)
        out={"schema":"btse-generated-recovery/v2","task":task,"source":source,
             "binding_sha256":binding,"state":"UNKNOWN","attempt":row["attempt"],
             "prior_child_retired":True,"lease_reacquired":True,
             "retry_authorized":False,"native_admission":False,
             "history":"UNRECONCILED_OR_NOT_STARTED"}
        if present(receipt):
            require(row["state"]=="UNKNOWN","RECOVERY_ALREADY_RECORDED")
            require(not present(pending),"PUBLICATION_CONFLICT")
            require(canonical(load_json(receipt))==canonical(out),"UNKNOWN_RECEIPT_DRIFT")
            return out
        # The intent is never a terminal result. Only R26 can authorize
        # publication, and a missing intent cannot be inferred from UNKNOWN.
        if present(pending):
            require(canonical(load_json(pending))==canonical(out),"UNKNOWN_RECEIPT_DRIFT")
        else:
            require(row["state"]=="RUNNING","UNKNOWN_RECEIPT_MISSING")
            write_json(pending,out)
        if row["state"]=="RUNNING":
            rec=go(root,task,control,"recover-exclusive")
            require(rec["state"]=="UNKNOWN" and rec["attempt"]==row["attempt"],
                    "RECOVERY_STATE_DRIFT")
        committed=go(root,task,control,"status")
        require(committed["state"]=="UNKNOWN" and committed["attempt"]==row["attempt"]
                and committed["verified_bytes"]==0 and not committed.get("digest"),
                "RECOVERY_STATE_DRIFT")
        publish(own,"recovery")
        return out

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("op",choices=("admit","dispatch","drain","status","recover"))
    p.add_argument("--root",type=Path,required=True)
    p.add_argument("--control",type=Path,required=True)
    p.add_argument("--foundry",type=Path,required=True)
    p.add_argument("--source",required=True)
    p.add_argument("--task")
    p.add_argument("--heartbeat",type=int,default=1)
    a=p.parse_args()
    try:
        require(a.op=="drain" or a.task is not None,"TASK_REQUIRED")
        if a.task is not None and a.task not in MODES:
            # Offline reconciliation of already enrolled generated jobs only.
            require(a.op in ("status","recover"),"TASK_NOT_ENROLLED")
            mode_for(a.task)
        if a.op=="admit":result=admit(a.root,a.task,a.control,a.source)
        elif a.op in ("dispatch","drain"):result=dispatch(a.root,a.foundry,a.control,
            a.source,a.task if a.op=="dispatch" else None,a.heartbeat)
        elif a.op=="status":result=status(a.root,a.task,a.foundry,a.control,a.source)
        else:result=recover(a.root,a.task,a.control,a.source)
        print(json.dumps(result,sort_keys=True))
        return 0
    except (Refused,RuntimeError,OSError,ValueError) as e:
        # Stable refusal code only; no paths, credentials or command arguments.
        code=str(e)
        if not code.isascii() or not code.replace("_","").isalnum() or len(code)>80:
            code="R75_RECONCILIATION_REQUIRED"
        print(code,file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
