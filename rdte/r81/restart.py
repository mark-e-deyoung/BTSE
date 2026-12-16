"""Hosted Linux, private owned directory and cooperating same-UID processes only."""
import os
from pathlib import Path
import socket
import stat
from rdte.r67.functional_trace import require
from rdte.r75.custody import (validate_lease, proc_occurrence, write_json,
                              load_json, present, syncdir)

SOCK = "btse-r76.sock"
PROOF = ".r81-socket.json"

def identity(root, fd, source):
    lease = validate_lease(root, fd)
    s = (root/SOCK).lstat()
    require(stat.S_ISSOCK(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o600
            and s.st_uid == os.geteuid() and s.st_nlink == 1, "SOCKET_TYPE")
    return dict(schema="r81/v1", source=source, lease=list(lease),
                boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                namespace=os.stat("/proc/self/ns/pid").st_ino,
                socket=[s.st_dev, s.st_ino, s.st_ctime_ns])

def publish(root, fd, source, inode):
    d = identity(root, fd, source)
    require(tuple(d["socket"][:2]) == inode, "BOUND_INODE_DRIFT")
    d.update(pid=os.getpid(), ticks=proc_occurrence(os.getpid())["start_ticks"])
    write_json(root/PROOF, d)
    return proof_identity(root, d)

def proof_identity(root, expected):
    from rdte.r75.custody import canonical
    proof = root/PROOF
    s = proof.lstat()
    require(canonical(load_json(proof)) == canonical(expected), "PROOF_DRIFT")
    return (s.st_dev, s.st_ino, s.st_ctime_ns, expected)

def check_close(root, fd, source, saved):
    expected = identity(root, fd, source)
    expected.update(pid=os.getpid(), ticks=proc_occurrence(os.getpid())["start_ticks"])
    require(proof_identity(root, expected) == saved, "PROOF_REPLACED")

def reclaim(root, fd, source):
    validate_lease(root, fd)
    path, proof = root/SOCK, root/PROOF
    if not present(path):
        require(not present(proof), "ORPHAN_SOCKET_WITNESS")
        return
    d = load_json(proof)
    pid, ticks = d.get("pid"), d.get("ticks")
    require(type(pid) is int and pid > 1 and type(ticks) is int and ticks > 0,
            "BAD_OWNER")
    expected = identity(root, fd, source)
    expected.update(pid=pid, ticks=ticks)
    from rdte.r75.custody import identity as digest
    require(digest(d) == digest(expected), "SOCKET_WITNESS_DRIFT")
    prior = proc_occurrence(pid)
    require(prior is None or prior["start_ticks"] != ticks, "OWNER_PRESENT")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(.3)
        try:
            probe.connect(str(path))
        except ConnectionRefusedError:
            pass
        else:
            raise RuntimeError("LISTENER_PRESENT")
    require(identity(root,fd,source)["socket"] == d["socket"] and
            digest(load_json(proof)) == digest(d), "SOCKET_CHANGED")
    path.unlink()
    proof.unlink()
    syncdir(root)
