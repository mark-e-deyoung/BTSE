"""Reduce generated fixture duplication only. Called under owner mutex after retirement."""
import os
import stat
from rdte.r65.test_full_transfer import fixture_files
from rdte.r67.functional_trace import require
from rdte.r72.common import gate, DYNAMIC_ID
from rdte.r75.custody import validate_lease, validate_enrollment, syncdir

def reclaim(root, fd, source, task, row):
    gate(root,source)
    validate_lease(root,fd)
    require(os.getenv("BTSE_R90_RECLAIM_FIXTURE")=="1" and DYNAMIC_ID.fullmatch(task)
            and row["task"]==task and row["state"]=="VERIFIED"
            and row["attempt"]==1 and row["history"]=="HISTORICAL_ONLY"
            and not row["native_admission"],"RECLAIM_REFUSED")
    validate_enrollment(root,task,source)
    work=root/task/"work"
    files=fixture_files()
    require(row["verified_bytes"]==sum(len(b) for _,b in files),"SIZE_DRIFT")
    pending=[]
    for kind in ("staging","seed","download"):
        for name,data in files:
            path=work/kind/"generated"/name
            for parent in path.parents:
                if parent==work: break
                d=parent.lstat()
                require(stat.S_ISDIR(d.st_mode) and d.st_uid==os.geteuid()
                        and d.st_dev==work.stat().st_dev,"DIRECTORY_DRIFT")
            try:
                s=path.lstat()
            except FileNotFoundError:
                require(kind!="staging","STAGING_MISSING")
                continue
            require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid()
                    and s.st_size==len(data) and path.read_bytes()==data,"COPY_DRIFT")
            if kind!="staging":
                pending.append((path,s))
    # No recursive removal. All eligible files were checked before the first unlink.
    for path,s in pending:
        now=path.lstat()
        require(os.path.samestat(s,now) and s.st_ctime_ns==now.st_ctime_ns,"COPY_REPLACED")
        path.unlink()
        syncdir(path.parent)
    return sum(s.st_size for _,s in pending)
