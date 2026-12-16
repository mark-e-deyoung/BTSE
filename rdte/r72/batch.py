"""R72 two-wave generated-only workload driver, not a production scheduler.
R26 owns task state; Foundry owns events. No provider or native authority.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import time
from rdte.r67.functional_trace import digest, identities, require, run_go, upstream
from rdte.r68.status import snapshot
from rdte.r72.common import ATTEMPT, TASKS, MODES, gate, policy, mode_for

MAX_LINE = 16384
MAX_CHILD_BYTES = 512*1024
MAX_CHILD_TIME = 60
SCOPE = "HOSTED_GENERATED_FOUR_TASK_TWO_WAVE_NOT_NATIVE"

def collect_child(proc, journal, tr, context, observer, mode, spec, go, cancel_event=None):
    """Only the child's bound pipe can contribute worker events."""
    partial = {digest({"have":n,"total":len(spec["piece_sha1"]),
                      "info_sha1":spec["info_sha1"]}):n for n in (1,2)}
    rows, pending = [], b""
    total, kill_pieces = 0, 0
    deadline = time.monotonic() + MAX_CHILD_TIME
    intervention = observed_recent_worker = False
    external_intervention = False
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        while sel.get_map():
            require(time.monotonic() < deadline, "CHILD_DEADLINE")
            observer.heartbeat("runtime_realization")
            if cancel_event is not None and cancel_event.is_set() and not external_intervention:
                observer.event("cancel_requested","runtime_realization")
                # Only this worker supervisor signals its own exact child.
                # R26 terminal cancellation is committed AFTER observed retirement.
                if proc.poll() is None:proc.terminate()
                external_intervention=True
            for key, _ in sel.select(0.1):
                data = os.read(key.fd, 65536)
                if not data:
                    sel.unregister(key.fileobj)
                    continue
                total += len(data)
                require(total <= MAX_CHILD_BYTES, "CHILD_STREAM_BUDGET")
                pending += data
                while b"\n" in pending:
                    raw, pending = pending.split(b"\n", 1)
                    raw += b"\n"
                    require(len(raw) <= MAX_LINE, "CHILD_LINE_BUDGET")
                    event, ctx = tr.decode(raw)
                    require(ctx == context, "CHILD_CONTEXT_MISMATCH")
                    receipt = journal.ingest(raw, time.monotonic_ns(), delivery="live")
                    require(receipt["disposition"] == "ACCEPTED", "CHILD_EVENT_REFUSED")
                    rows.append(event)
                    if event["event"] == "worker_heartbeat":
                        proj = journal.project(time.monotonic_ns())
                        worker = next(s for s in proj["streams"] if s["role"]=="worker")
                        observed_recent_worker |= worker["heartbeat_freshness"]=="RECENT"
                    if (mode != "complete" and not intervention and
                        event["event"]=="progress" and event["evidence_sha256"] in partial):
                        kill_pieces = partial[event["evidence_sha256"]]
                        if mode=="cancel":
                            observer.event("cancel_requested","runtime_realization")
                            require(go("cancel")["state"]=="CANCELLED","CANCEL_FENCE")
                            proc.terminate()
                        else:
                            proc.kill()
                        intervention = True
                require(len(pending) <= MAX_LINE, "CHILD_LINE_BUDGET")
    require(not pending, "TRUNCATED_CHILD_EVENT")
    code = proc.wait(timeout=5)
    pulses = [r for r in rows if r["event"]=="worker_heartbeat"]
    progress = [r for r in rows if r["event"]=="progress"]
    terminals = [r for r in rows if r["event"]=="terminal"]
    waiting_pulses=[r for r in pulses if r["phase"]=="waiting" and
                    r["last_progress_age_ns"] is None]
    if external_intervention:
        # Early cancellation may legitimately precede first pulse or progress.
        # An unrelated failed child is not positive cancellation evidence.
        require(code==-15 or (code==0 and len(terminals)==1 and
                terminals[0]["outcome"]=="completed"),"EXTERNAL_CANCEL_RETIREMENT_UNCERTAIN")
    else:
        require(observed_recent_worker and pulses and progress,"CHILD_OBSERVATION_MISSING")
        require(len(waiting_pulses)>=2,"CHILD_WAITING_CADENCE_MISSING")
    if external_intervention:pass
    elif mode=="complete":
        require(code==0 and len(terminals)==1 and terminals[0]["outcome"]=="completed",
                "CHILD_COMPLETION_REFUSED")
    else:
        require(intervention and kill_pieces in (1,2) and
                code==(-9 if mode=="crash" else -15) and not terminals,
                "CHILD_RETIREMENT_OR_PARTIAL_MISSING")
    return {"child_exit":code,"partial_pieces":kill_pieces,"worker_pulses":len(pulses),
            "worker_progress_events":len(progress),"waiting_pulses_without_progress":len(waiting_pulses),
            "observed_recent_worker":observed_recent_worker,
            "worker_terminal_reported":bool(terminals),
            "external_cancel_observed":external_intervention,
            "first_worker_pulse_precedes_progress":bool(pulses and progress and
                pulses[0]["sequence"]<progress[0]["sequence"])}

def run_task(root, task, foundry, control, source, heartbeat=1, log_level="error",
             *, enrolled=False, lease_fd=None, cancel_event=None, finalize_lock=None):
    gate(root, source)
    mode = mode_for(task)
    require(cancel_event is None or (enrolled and mode=="complete" and finalize_lock is not None),
            "EXTERNAL_CANCEL_SCOPE_REFUSED")
    pol = policy(heartbeat, log_level)
    own = root/task
    state, work = own/"state", own/"work"
    if enrolled:
        from rdte.r75.custody import validate_lease, validate_enrollment, record_launch, dispatch_evidence
        validate_lease(root,lease_fd)
        enrollment=validate_enrollment(root,task,source)
    else:
        own.mkdir(mode=0o700) # exclusive; never replace retained evidence
        state.mkdir(mode=0o700); work.mkdir(mode=0o700)
    manifest_path = own/"manifest.json"
    stage = work/"staging"
    ledger = own/"foundry.jsonl"
    anchor = own/"anchor.json"
    from rdte.r65.test_full_transfer import fixture_files, manifest
    spec, raw, _ = manifest(fixture_files())
    expected_manifest=(json.dumps(spec,sort_keys=True)+"\n").encode()
    if enrolled:
        require(manifest_path.read_bytes()==expected_manifest,"ENROLLED_MANIFEST_DRIFT")
        require(not dispatch_evidence(own),
                "ENROLLED_EFFECT_RECONCILIATION_REQUIRED")
    else:
        manifest_path.write_bytes(expected_manifest)
    ev,tr,jo = upstream(foundry)
    contexts = identities(task,ATTEMPT,ev,source_sha=source)
    journal = jo.Journal.create(ledger, contexts, max_events=512,
                                 max_records=1024, max_bytes=1024*1024)
    def emitter(idx):
        def sink(line):
            receipt=journal.ingest(line.encode(),time.monotonic_ns(),delivery="live")
            require(receipt["disposition"]=="ACCEPTED","LOCAL_EVENT_REFUSED")
        return ev.Emitter(contexts[idx],pol,sink)
    ctl, observer, validator = [emitter(i) for i in (0,1,3)]
    def go(command, *, attempt=0, success=True):
        # The store uses nonblocking flock. Serialize local bridge calls with
        # service reads and cancellation. The owner supplies a reentrant lock.
        with (finalize_lock if finalize_lock is not None else nullcontext()):
            return run_go(control,state,manifest_path,stage,command,
                      attempt=attempt,success=success,request=task)
    proc = None
    claimed = False
    retired = False
    try:
        ctl.event("started","dispatch" if enrolled else "admission")
        if enrolled:
            first=go("status")
            require(first["state"]=="QUEUED" and first["attempt"]==0,"ENROLLED_STATE_NOT_QUEUED")
            # Bind retained original admission receipt, not a new admission occurrence.
            ctl.event("evidence","admission",evidence_sha256=enrollment["admission_sha256"])
        else:
            first = go("prepare")
            second = go("prepare")
            require(first==second and first["state"]=="QUEUED","ADMISSION_NOT_IDEMPOTENT")
            ctl.event("admission","admission",outcome="accepted",evidence_sha256=digest(first))
        claim=go("claim")
        require(claim["state"]=="RUNNING" and claim["attempt"]==1,"CLAIM_REFUSED")
        claimed=True
        go("claim",success=False)
        ctl.event("dispatch","dispatch",outcome="accepted",evidence_sha256=digest(claim))
        ctl.event("terminal","dispatch",outcome="completed")
        observer.event("started","runtime_realization")
        cmd=[sys.executable,"-m","rdte.r72.worker",
            "--root",str(work),"--foundry",str(foundry),"--source",source,
            "--task",task,"--heartbeat",str(heartbeat),"--log-level",log_level]
        if enrolled:
            cmd += ["--lease-fd",str(lease_fd)]
            launch=record_launch(root,task,source,claim["attempt"],lease_fd)
        proc=subprocess.Popen(cmd,stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              bufsize=0,pass_fds=(lease_fd,) if enrolled else ())
        if enrolled:
            from rdte.r75.custody import record_worker
            record_worker(root,task,source,proc.pid,lease_fd,launch)
        child=collect_child(proc,journal,tr,contexts[2],observer,mode,spec,go,cancel_event)
        retired=True
        # Linearize completion vs accepted cancellation with the service owner.
        # Never accept a cancel after VERIFIED, or report a retired child before wait().
        with (finalize_lock if finalize_lock is not None else nullcontext()):
            dynamic_cancel=cancel_event is not None and cancel_event.is_set()
            if dynamic_cancel and not child["external_cancel_observed"]:
                observer.event("cancel_requested","runtime_realization")
            observer.event("retirement","retirement",outcome="completed",
                           evidence_sha256=digest({"child_exit":child["child_exit"]}))
            observer.event("terminal","retirement",outcome="completed")
            validator.event("started","reconciliation")
            if dynamic_cancel:
                require(go("cancel")["state"]=="CANCELLED","EXTERNAL_CANCEL_FENCE")
                # Retain any already-staged bytes, never publish or certify them.
                expected="CANCELLED"
            elif mode=="complete":
                result=go("finish",attempt=1)
                require(result["state"]=="VERIFIED" and result["digest"]==hashlib.sha256(raw).hexdigest(),
                        "FINISH_MISMATCH")
                expected="VERIFIED"
                validator.event("verification","qualification",outcome="verified",evidence_sha256=digest(result))
            elif mode=="crash":
                require(not stage.exists(),"PARTIAL_STAGE_PRESENT")
                require(go("recover-exclusive")["state"]=="UNKNOWN","CRASH_NOT_UNKNOWN")
                expected="UNKNOWN"
            else:
                require(not stage.exists(),"CANCEL_STAGE_PRESENT")
                expected="CANCELLED"
        reopened=go("status")
        require(reopened["state"]==expected and reopened["attempt"]==1,"REOPEN_DRIFT")
        go("claim",success=False)
        go("finish",attempt=1,success=False)
        validator.event("reconciliation","reconciliation",outcome="completed",
                        evidence_sha256=digest(reopened))
        validator.event("terminal","reconciliation",outcome="completed")
        cursor=journal.cursor()
    except BaseException:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        # Reconcile a consumed claim only after the actual owned child is gone.
        if claimed and (proc is None or proc.poll() is not None):
            try:
                if go("status")["state"]=="RUNNING":
                    go("recover-exclusive")
            except Exception:
                pass # retain original failure; next actor must reconcile
        raise
    finally:
        if proc is not None:
            if proc.poll() is None:
                proc.kill();proc.wait(timeout=5)
            proc.stdout.close()
        journal.close()
    anchor.write_text(json.dumps(cursor,sort_keys=True)+"\n")
    with (finalize_lock if finalize_lock is not None else nullcontext()):
        view=snapshot(control,state,manifest_path,stage,ledger,anchor,foundry,
                  task,ATTEMPT,task,1,source_sha=source)
    require(view["task_state"]==expected and view["history_view"]=="HISTORICAL_ONLY",
            "HISTORICAL_PARITY")
    worker=next(s for s in view["spans"] if s["role"]=="worker")
    require(worker["heartbeat_freshness"]!="RECENT","REPLAY_FALSE_FRESHNESS")
    require(not any(view[k] for k in ("native_admission","hlib_grant_proven",
              "gateway_egress_proven","native_effect_verified","retry_authorized","production_ready")),
              "SCOPE_ESCALATION")
    return {"task":task,"mode":mode,"state":view["task_state"],"attempt":view["task_attempt"],
            "verified_bytes":view["task_verified_bytes"],"digest":view["task_digest"],
            "work_id":view["logical_work_id"],"trace_id":view["trace_id"],
            "attempt_id":view["attempt_id"],"history":view["history_view"],
            "historical_worker_freshness":worker["heartbeat_freshness"],
            "original_journal_records":cursor["records"],"idempotent_prepare":not enrolled,
            "prior_enrollment_consumed":enrolled,
            "duplicate_claim_refused":True,"terminal_reclaim_refused":True,
            "child_retired":retired,**child}

def run_batch(root, foundry, control, source, heartbeat=1, log_level="error"):
    gate(root,source)
    policy(heartbeat,log_level)
    require(not any(root.iterdir()),"BATCH_ROOT_NOT_EMPTY")
    output=[]
    with ThreadPoolExecutor(max_workers=2) as pool:
        for wave in (TASKS[:2], TASKS[2:]):
            futures=[pool.submit(run_task,root,name,foundry,control,source,heartbeat,log_level)
                     for name,_ in wave]
            output.extend(f.result() for f in futures)
    return {"classification":SCOPE,"source":source,"waves":2,"max_parallel":2,
            "native_admission":False,"production_ready":False,"retry_authorized":False,
            "tasks":output}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("root","foundry","control"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--source",required=True)
    p.add_argument("--heartbeat",type=int,default=1)
    p.add_argument("--log-level",default="error")
    a=p.parse_args()
    print(json.dumps(run_batch(a.root,a.foundry,a.control,a.source,a.heartbeat,a.log_level),sort_keys=True))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
