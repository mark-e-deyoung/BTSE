"""Offline generated-only launch budget inspection. Never create or reset state."""
import argparse
import json
import os
from pathlib import Path
from rdte.r72.common import gate
from rdte.r75.custody import LOCK, private_dir, private_file
from rdte.r84.supervisor import read_budget

def inspect(root,source):
    status="CUSTODY_REFUSED"
    used=None
    try:
        gate(root,source)
        if os.getenv("BTSE_R76_GENERATED_ONLY")!="1":
            raise ValueError("guard")
        ledger=root/".r85-supervisor"
        private_dir(ledger)
        private_file(ledger/LOCK)
        fd=os.open(ledger/LOCK,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            used,_=read_budget(ledger,fd,source)
            status=("EXHAUSTED" if used==3 else "RESERVED" if used else "EMPTY")
        finally:
            os.close(fd)
    except (ValueError,RuntimeError,OSError) as exc:
        if str(exc)=="CONTROLLER_LEASE_BUSY":
            status="BUSY"
    return dict(schema="r87-budget/v1",status=status,consumed=used,
                reset_authorized=False,task_retry_authorized=False,
                launch_authorized=False)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,required=True)
    p.add_argument("--source",required=True)
    a=p.parse_args()
    result=inspect(a.root,a.source)
    print(json.dumps(result,sort_keys=True))
    raise SystemExit(0 if result["status"]=="EMPTY" else 2)
