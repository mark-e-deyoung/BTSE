"""R75 Linux generated-only owned-root lease and durable enrollment custody."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
from rdte.r67.functional_trace import require
from rdte.r72.common import MODES

LOCK=".r75-owner.lock"
PROTOCOL="INHERITED_OPEN_FILE_DESCRIPTION_V1"
SCHEMA="btse-r75-generated-enrollment/v1"

def private_dir(p):
    require(p.is_dir() and not p.is_symlink() and p.resolve(strict=True)==p,
            "OWNED_DIR_REFUSED")
    s=p.stat()
    require(s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,
            "OWNED_DIR_REFUSED")

def private_file(p):
    s=p.lstat()
    require(stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_uid==os.geteuid()
            and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1,
            "OWNED_FILE_REFUSED")
    return s

def syncdir(p):
    fd=os.open(p,os.O_DIRECTORY|os.O_RDONLY|os.O_CLOEXEC)
    try:os.fsync(fd)
    finally:os.close(fd)

def write_once(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as file:
        file.write(data);file.flush();os.fsync(file.fileno())
    syncdir(path.parent)

def write_json(path,doc):
    write_once(path,(json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode())

def load_json(p):
    private_file(p)
    require(0<p.stat().st_size<=65536,"CUSTODY_BUDGET")
    def unique(pairs):
        out={}
        for k,v in pairs:
            require(k not in out,"DUPLICATE_CUSTODY_KEY");out[k]=v
        return out
    d=json.loads(p.read_bytes(),object_pairs_hook=unique)
    require(type(d) is dict,"CUSTODY_SHAPE")
    return d

def validate_lease(root,fd):
    private_dir(root)
    require(type(fd) is int and fd>=0,"LEASE_FD_REFUSED")
    s=os.fstat(fd);p=private_file(root/LOCK)
    require((s.st_dev,s.st_ino)==(p.st_dev,p.st_ino),"LEASE_INODE_DRIFT")
    # Same inherited open file description: no independent unlock permitted.
    try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except BlockingIOError:raise RuntimeError("CONTROLLER_LEASE_BUSY") from None
    return (s.st_dev,s.st_ino)

@contextmanager
def owner_lease(root):
    private_dir(root)
    fd=os.open(root/LOCK,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        validate_lease(root,fd)
        yield fd
    finally:
        # Never explicitly LOCK_UN: surviving children hold this same OFD.
        os.close(fd)

def proc_occurrence(pid):
    require(type(pid) is int and pid>1,"PID_REFUSED")
    try:
        raw=Path("/proc")/str(pid)/"stat"
        fields=raw.read_text().rsplit(")",1)[1].split()
        return {"state":fields[0],"parent":int(fields[1]),"start_ticks":int(fields[19])}
    except FileNotFoundError:
        return None

def record_worker(root,task,source,pid,fd):
    dev,ino=validate_lease(root,fd)
    occ=proc_occurrence(pid)
    require(occ is not None and occ["parent"]==os.getpid() and occ["state"]!="Z",
            "OWNED_CHILD_OCCURRENCE_MISSING")
    write_json(root/task/"worker-binding.json",{"schema":"btse-r75-child-binding/v1",
        "source":source,"task":task,"pid":pid,"start_ticks":occ["start_ticks"],
        "parent_pid":os.getpid(),"lease_device":dev,"lease_inode":ino,
        "lease_protocol":PROTOCOL})

def validate_enrollment(root,task,source):
    require(task in MODES,"TASK_NOT_ENROLLED")
    own=root/task
    for p in (own,own/"state",own/"work"):private_dir(p)
    path=own/"manifest.json";private_file(path)
    require(0<path.stat().st_size<=32768,"MANIFEST_BUDGET")
    d=load_json(own/"enrollment.json")
    receipt=load_json(own/"admission-receipt.json")
    digest=lambda b:hashlib.sha256(b).hexdigest()
    require(set(d)=={"schema","source","task","mode","manifest_sha256","admission_sha256","lease_protocol"}
        and d["schema"]==SCHEMA and d["source"]==source and d["task"]==task and
        d["mode"]==MODES[task] and d["lease_protocol"]==PROTOCOL and
        d["manifest_sha256"]==digest(path.read_bytes()) and
        d["admission_sha256"]==digest((own/"admission-receipt.json").read_bytes()),
        "ENROLLMENT_RECONCILIATION_REQUIRED")
    require(receipt.get("operation")=="prepare" and receipt.get("state")=="QUEUED"
            and receipt.get("attempt")==0 and receipt.get("synthetic_only") is True
            and receipt.get("authority_admitted") is False,"ADMISSION_RECEIPT_REFUSED")
    return d
