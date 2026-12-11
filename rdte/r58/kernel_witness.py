"""Narrow, read-only host-kernel witness for the fixed public R57 test fixture.

Only the already-running generated-only btse-r50-ci on a disposable hosted
runner is supported. No arbitrary PID argument, shell, memory/secret capture,
network traffic observation, native appliance access, or actuation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

import witness as w
import verify_capsule as v

CLASSIFICATION = "HOSTED_KERNEL_READBACK_NOT_NATIVE"
LIMIT = 1024 * 1024
HEX64 = re.compile(r"[0-9a-f]{64}")

def require(ok, code):
    if not ok:
        raise ValueError(code)

def bounded(path):
    with path.open("rb") as f:
        data = f.read(LIMIT + 1)
    require(len(data) <= LIMIT, "READ_BOUND")
    return data.decode("utf-8", errors="strict")

def fields(text):
    rows = {}
    for line in text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            require(key not in rows, "DUPLICATE_STATUS_FIELD")
            rows[key] = value.strip()
    return rows

def project_status(raw):
    s = fields(raw)
    for k in ("Uid", "Gid"):
        require(s[k].split() == ["10001"] * 4, "EFFECTIVE_IDENTITY")
    require(all(g == "10001" for g in s["Groups"].split()), "SUPPLEMENTARY_GROUP")
    require(s["NoNewPrivs"] == "1", "NO_NEW_PRIVILEGES")
    for k in ("CapEff", "CapPrm", "CapBnd", "CapAmb", "CapInh"):
        require(re.fullmatch(r"[0-9a-fA-F]{16}", s[k]) is not None and int(s[k], 16) == 0,
                "CAPABILITY_STATE")
    require(s["Seccomp"] == "2", "SECCOMP_MODE")
    return {"uid":10001,"gid":10001,"supplementary_groups_limited":True,
            "no_new_privileges":True,"capability_sets_empty":True,"seccomp_filter_mode":True}

def project_mounts(raw):
    targets = {"/": [], "/state": []}
    for line in raw.splitlines():
        pair = line.split(" - ")
        require(len(pair) == 2, "MOUNTINFO_FORMAT")
        a, b = pair[0].split(), pair[1].split()
        require(len(a) >= 6 and len(b) >= 3, "MOUNTINFO_FIELDS")
        if a[4] in targets:
            targets[a[4]].append(set(a[5].split(",")))
    for path, want, other in (("/", "ro", "rw"), ("/state", "rw", "ro")):
        require(len(targets[path]) == 1, "MOUNT_CARDINALITY")
        options = targets[path][0]
        require(want in options and other not in options, "MOUNT_PERMISSION")
    return {"root_mount_read_only":True,"state_mount_writable":True}

def start_time(raw):
    # /proc/PID/stat field 22; comm may contain spaces and parentheses.
    left, sep, tail = raw.rpartition(")")
    require(bool(sep) and "(" in left, "PROC_STAT_FORMAT")
    items = tail.split()
    require(len(items) >= 20 and items[19].isdigit(), "PROC_START_TIME")
    return int(items[19])

def cgroup_relative(raw, cid):
    require(type(cid) is str and HEX64.fullmatch(cid) is not None, "CONTAINER_ID")
    rows = raw.splitlines()
    require(len(rows) == 1 and rows[0].startswith("0::"), "CGROUP_V2_REQUIRED")
    path = rows[0][3:]
    # Exact common Docker-owned cgroup path; refuse rather than guess another layout.
    require(path in ("/system.slice/docker-" + cid + ".scope", "/docker/" + cid),
            "CGROUP_LAYOUT_UNQUALIFIED")
    return path[1:]

def project_limits(memory_max, pids_max, memory_current, pids_current):
    require(memory_max.strip() == "134217728" and pids_max.strip() == "64", "CGROUP_LIMITS")
    current = (memory_current.strip(), pids_current.strip())
    require(all(re.fullmatch(r"[0-9]{1,12}", x) is not None for x in current), "CGROUP_CURRENT_FORMAT")
    mem, pids = map(int, current)
    require(0 < mem <= 134217728 and 0 < pids <= 64, "CGROUP_CURRENT_RANGE")
    return {"memory_max_bytes":134217728,"pids_max":64,
            "memory_current_bytes":mem,"pids_current":pids,
            "sample_is_peak":False}

def bind(row, state):
    require(row is not None, "FIXTURE_MISSING")
    cid = row["Id"]
    require(type(cid) is str and HEX64.fullmatch(cid) is not None, "CONTAINER_ID")
    require(row["Name"] == "/" + w.NAME and row["Image"] == v.IMAGE
            and row["Config"]["Image"] == "btse-r50:fixture"
            and "BTSE_R42_GENERATED_ONLY=1" in row["Config"]["Env"], "FIXTURE_IDENTITY")
    require(row["State"]["Running"] is True and type(row["State"]["Pid"]) is int
            and row["State"]["Pid"] > 1, "FIXTURE_PID")
    require(row["HostConfig"]["NetworkMode"] == "none"
            and row["HostConfig"]["Privileged"] is False, "FIXTURE_SCOPE")
    m = row["Mounts"]
    require(len(m) == 1 and m[0]["Type"] == "bind"
            and m[0]["Source"] == str(state) and m[0]["Destination"] == "/state",
            "FIXTURE_STATE")
    return cid, row["State"]["Pid"]

def capture(state, marker):
    require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "HOSTED_FIXTURE_REQUIRED")
    require(state.parent == Path("/tmp") and re.fullmatch(r"btse-r50-generated\.[a-zA-Z0-9]+",state.name),
            "STATE_NAMESPACE")
    require(marker.is_file() and not marker.is_symlink() and
            marker.read_text() == "FIXED_GENERATED_FIXTURE_ONLY\n", "FIXTURE_MARKER")
    st = state.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == 10001 and st.st_gid == 10001
            and stat.S_IMODE(st.st_mode) == 0o700, "STATE_OWNER")
    cid, pid = bind(w.container(), state)
    proc = Path("/proc") / str(pid)
    before = start_time(bounded(proc/"stat"))
    status = project_status(bounded(proc/"status"))
    mounts = project_mounts(bounded(proc/"mountinfo"))
    # Compare namespace identities only, never inspect traffic or other processes.
    separate = {}
    for name in ("mnt", "pid", "net"):
        separate[name] = os.readlink(proc/"ns"/name) != os.readlink(Path("/proc/self/ns")/name)
        require(separate[name], "NAMESPACE_NOT_SEPARATE")
    relative = cgroup_relative(bounded(proc/"cgroup"), cid)
    root = Path("/sys/fs/cgroup")
    directory = root / relative
    require(directory.resolve() == directory and directory.is_dir(), "CGROUP_PATH")
    limits = project_limits(*(bounded(directory/k) for k in
                             ("memory.max","pids.max","memory.current","pids.current")))
    require(start_time(bounded(proc/"stat")) == before and bind(w.container(), state) == (cid,pid),
            "FIXTURE_IDENTITY_CHANGED")
    return {"classification":CLASSIFICATION,"image_id":v.IMAGE,
            "container_occurrence_sha256":hashlib.sha256(cid.encode()).hexdigest(),
            "identity_stable":True,"status":status,"mounts":mounts,
            "namespace_separate":separate,"cgroup":limits,
            "network_egress_effect_proven":False,"seccomp_policy_proven":False,
            "native_executed":False,"provider_admitted":False,"production_ready":False}

if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--state",required=True,type=Path)
    a.add_argument("--marker",required=True,type=Path)
    a.add_argument("--out",required=True,type=Path)
    x = a.parse_args()
    result = capture(x.state,x.marker)
    with x.out.open("x") as f:
        f.write(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))
