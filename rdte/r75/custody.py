"""R75 Linux generated-only owned-root lease and durable enrollment custody."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import secrets
from rdte.r67.functional_trace import require
from rdte.r72.common import mode_for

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

def canonical(doc):
    return (json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode()

def write_json(path,doc):
    write_once(path,canonical(doc))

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

def identity(doc):
    return hashlib.sha256(canonical(doc)).hexdigest()

def present(path):
    return path.exists() or path.is_symlink()

def dispatch_evidence(own):
    return any(present(own/name) for name in (
        "foundry.jsonl","anchor.json","prelaunch.json","worker-binding.pending",
        "worker-binding.json","recovery.pending","recovery.json","work/staging"))

def publish(own,name):
    # Exclusive owner, same directory. Reopen after a crash by using the
    # surviving name. Never replace a final file or accept both names.
    pending=own/(name+".pending")
    final=own/(name+".json")
    private_file(pending)
    require(not present(final),"PUBLICATION_CONFLICT")
    os.rename(pending,final)
    syncdir(own)

def record_launch(root,task,source,attempt,fd):
    dev,ino=validate_lease(root,fd)
    launch={"schema":"btse-generated-launch/v1","task":task,"source":source,
            "attempt":attempt,"launch_id":secrets.token_hex(16),"parent_pid":os.getpid(),
            "lease_device":dev,"lease_inode":ino,"lease_protocol":PROTOCOL}
    write_json(root/task/"prelaunch.json",launch)
    return launch

def record_worker(root,task,source,pid,fd,launch):
    dev,ino=validate_lease(root,fd)
    occ=proc_occurrence(pid)
    require(occ is not None and occ["parent"]==os.getpid() and occ["state"]!="Z",
            "OWNED_CHILD_OCCURRENCE_MISSING")
    own=root/task
    write_json(own/"worker-binding.pending",{"schema":"btse-r75-child-binding/v2",
        "source":source,"task":task,"pid":pid,"start_ticks":occ["start_ticks"],
        "parent_pid":os.getpid(),"lease_device":dev,"lease_inode":ino,
        "lease_protocol":PROTOCOL,"prelaunch_sha256":identity(launch)})
    publish(own,"worker-binding")

def retired_binding(root,task,source,attempt,fd):
    own=root/task
    dev,ino=validate_lease(root,fd)
    require(present(own/"prelaunch.json"),"PRELAUNCH_MISSING")
    launch=load_json(own/"prelaunch.json")
    nonce=launch.get("launch_id")
    parent=launch.get("parent_pid")
    require(type(nonce) is str and len(nonce)==32 and
            all(c in "0123456789abcdef" for c in nonce) and
            type(parent) is int and parent>0,"PRELAUNCH_REFUSED")
    expected={"schema":"btse-generated-launch/v1","task":task,"source":source,
              "attempt":attempt,"launch_id":nonce,"parent_pid":parent,
              "lease_device":dev,"lease_inode":ino,"lease_protocol":PROTOCOL}
    require(canonical(launch)==canonical(expected),"PRELAUNCH_REFUSED")
    final,pending=own/"worker-binding.json",own/"worker-binding.pending"
    require(present(final) or present(pending),"WORKER_BINDING_MISSING")
    require(not (present(final) and present(pending)),"PUBLICATION_CONFLICT")
    b=load_json(final if present(final) else pending)
    pid,ticks=b.get("pid"),b.get("start_ticks")
    require(type(pid) is int and pid>1 and pid!=parent and
            type(ticks) is int and ticks>0,"WORKER_BINDING_REFUSED")
    expected={"schema":"btse-r75-child-binding/v2","source":source,"task":task,
              "pid":pid,"start_ticks":ticks,"parent_pid":parent,"lease_device":dev,
              "lease_inode":ino,"lease_protocol":PROTOCOL,"prelaunch_sha256":identity(launch)}
    require(canonical(b)==canonical(expected),"WORKER_BINDING_REFUSED")
    occ=proc_occurrence(pid)
    require(occ is None or occ["start_ticks"]!=ticks or occ["state"]=="Z",
            "PRIOR_OWNED_CHILD_NOT_RETIRED")
    if present(pending):
        publish(own,"worker-binding")
    return identity(b)

def validate_enrollment(root,task,source):
    mode = mode_for(task)
    own=root/task
    for p in (own,own/"state",own/"work"):private_dir(p)
    path=own/"manifest.json";private_file(path)
    require(0<path.stat().st_size<=32768,"MANIFEST_BUDGET")
    d=load_json(own/"enrollment.json")
    receipt=load_json(own/"admission-receipt.json")
    digest=lambda b:hashlib.sha256(b).hexdigest()
    require(set(d)=={"schema","source","task","mode","manifest_sha256","admission_sha256","lease_protocol"}
        and d["schema"]==SCHEMA and d["source"]==source and d["task"]==task and
        d["mode"]==mode and d["lease_protocol"]==PROTOCOL and
        d["manifest_sha256"]==digest(path.read_bytes()) and
        d["admission_sha256"]==digest((own/"admission-receipt.json").read_bytes()),
        "ENROLLMENT_RECONCILIATION_REQUIRED")
    require(receipt.get("operation")=="prepare" and receipt.get("state")=="QUEUED"
            and receipt.get("attempt")==0 and receipt.get("synthetic_only") is True
            and receipt.get("authority_admitted") is False,"ADMISSION_RECEIPT_REFUSED")
    return d
