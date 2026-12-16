"""Bounded Linux fixture supervision. R76 alone owns service and task custody."""
import json
import os
import signal
import subprocess
import sys
import threading
import time

from rdte.r76.service import arguments
from rdte.r72.common import gate
from rdte.r75.custody import (owner_lease, validate_lease, write_json,
    load_json, canonical, syncdir, LOCK)

def main():
    args = arguments()
    try:
        gate(args.root,args.source)
        if os.getenv("BTSE_R76_GENERATED_ONLY") != "1":
            return 2
        ledger = args.root/".r85-supervisor"
        ledger.mkdir(mode=0o700,exist_ok=True)
        syncdir(args.root)
        with owner_lease(ledger) as fd:
            used,record=read_budget(ledger,fd,args.source)
            return supervise(ledger,fd,used,record)
    except (OSError,ValueError,RuntimeError) as error:
        reason="supervisor_busy" if str(error)=="CONTROLLER_LEASE_BUSY" else "custody_refused"
        print(json.dumps(dict(event=reason,task_retry_authorized=False)),flush=True)
        return 2

def read_budget(ledger,fd,source):
    dev,ino = validate_lease(ledger,fd)
    def record(n):
        return dict(schema="r85/v1",source=source,slot=n,lease=[dev,ino])
    names={p.name for p in ledger.iterdir()}-{LOCK}
    used=len(names)
    if used>3 or names!={str(i) for i in range(1,used+1)}:
        raise ValueError("budget shape")
    for n in range(1,used+1):
        if canonical(load_json(ledger/str(n)))!=canonical(record(n)):
            raise ValueError("budget drift")
    return used,record

def slot_identity(slot, expected):
    s=slot.lstat()
    if canonical(load_json(slot))!=canonical(expected):
        raise ValueError("budget drift")
    return (s.st_dev,s.st_ino,s.st_ctime_ns)

def supervise(ledger,fd,used,record):
    if os.getenv("BTSE_R76_GENERATED_ONLY") != "1":
        return 2
    stopping = threading.Event()
    def stop(signum, frame):
        stopping.set()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    start = time.monotonic()
    def emit(event, **fields):
        print(json.dumps(dict(event=event, generation=generation,
                              elapsed_ms=int((time.monotonic()-start)*1000),
                              task_retry_authorized=False, **fields)), flush=True)
    if used==3:
        generation=3
        emit("budget_exhausted")
        return 3
    for generation in range(used+1,4):
        if stopping.is_set():
            emit("stopped")
            return 0
        validate_lease(ledger,fd)
        slot=ledger/str(generation)
        write_json(slot,record(generation))
        saved=slot_identity(slot,record(generation))
        if stopping.is_set():
            emit("reservation_retained")
            return 2
        child = subprocess.Popen([sys.executable,"-m","rdte.r76.service",*sys.argv[1:]],
                                 stdout=subprocess.DEVNULL,pass_fds=(fd,))
        try:
            emit("spawn", pid=child.pid)
            while child.poll() is None:
                if stopping.wait(1):
                    child.terminate()
                    try:
                        child.wait(timeout=80)
                    except subprocess.TimeoutExpired:
                        emit("stop_timeout")
                        return 4
                    break
                if child.poll() is None:
                    emit("heartbeat", pid=child.pid, scope="process_only")
            code=child.returncode
            emit("exit", code=code)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
        if stopping.is_set() or code == 0:
            if code==0:
                validate_lease(ledger,fd)
                if slot_identity(slot,record(generation))!=saved:
                    raise ValueError("budget drift")
                slot.unlink()
                syncdir(ledger)
            emit("stopped" if code==0 else "stop_failed")
            return 0 if code==0 else 2
        if code != -signal.SIGKILL:
            emit("reconciliation_required")
            return 2
        if generation==3:
            emit("budget_exhausted")
            return 3
        delay=.25*generation
        emit("restart_pending", delay_ms=int(delay*1000))
        stopping.wait(delay)

if __name__=="__main__":
    sys.exit(main())
