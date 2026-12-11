"""Independent daemon readback for the fixed, generated-only hosted replay.

Read only except retirement of the exact image in a fresh disposable runner.
No native guest or production runtime, no registry operation.
"""
import argparse
import json
from pathlib import Path
import subprocess
import os
import observe_import as imports
import project_transport as p
import verify_capsule as v

NAME = "btse-r50-ci"
MEMORY = 134217728

def container():
    r = imports.docker("container", "inspect", NAME)
    if r.returncode == 0:
        rows = v.parse(r.stdout)
        v.require(len(rows) == 1, "container inspect cardinality")
        return rows[0]
    v.require("No such container" in r.stderr or "No such object" in r.stderr,
              "container observation unavailable")
    return None

def write(path, report):
    path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))

def preflight(marker):
    v.require(imports.docker("info", "--format", "{{.ServerVersion}}").returncode == 0, "daemon unavailable")
    v.require(container() is None and imports.inspect(v.IMAGE) is None and imports.inspect(p.TAG) is None,
              "fresh runner fixture scope required")
    with marker.open("x") as f:
        f.write("FIXED_GENERATED_FIXTURE_ONLY\n")

def running(state, out):
    row = container()
    v.require(row is not None, "running fixture absent")
    cfg, host, runtime = row["Config"], row["HostConfig"], row["State"]
    v.require(row["Image"] == v.IMAGE and cfg["Image"] == p.TAG, "container image identity")
    v.require(runtime["Running"] is True and type(runtime["Pid"]) is int and runtime["Pid"] > 0,
              "running state")
    v.require(cfg["User"] == "10001:10001" and host["NetworkMode"] == "none"
              and host["ReadonlyRootfs"] is True and host["Privileged"] is False,
              "effective daemon config")
    v.require(host["CapDrop"] == ["ALL"] and not host.get("CapAdd")
              and host["SecurityOpt"] in (["no-new-privileges"], ["no-new-privileges:true"]),
              "capability or privilege config")
    v.require(type(host["Memory"]) is int and host["Memory"] == MEMORY
              and type(host["PidsLimit"]) is int and host["PidsLimit"] == 64, "resource limits")
    v.require(not host.get("PortBindings") and not row["NetworkSettings"].get("Ports"), "host ports")
    mounts = row["Mounts"]
    v.require(len(mounts) == 1, "mount count")
    m = mounts[0]
    v.require(m["Type"] == "bind" and m["Source"] == str(state) and m["Destination"] == "/state"
              and m["RW"] is True, "owned state mount")
    networks = row["NetworkSettings"].get("Networks")
    v.require(type(networks) is dict and set(networks) <= {"none"}, "unexpected network attachment")
    for n in networks.values():
        v.require(not n.get("IPAddress") and not n.get("GlobalIPv6Address"), "unexpected network address")
    version = imports.docker("version", "--format", "{{.Server.Version}}")
    v.require(version.returncode == 0 and version.stdout.strip(), "daemon version")
    write(out, {"classification": "HOSTED_DAEMON_READBACK_NOT_NATIVE",
                "docker_server_version": version.stdout.strip(),
                "image_id": row["Image"], "running": True, "user": cfg["User"],
                "network_mode": host["NetworkMode"], "read_only_root": host["ReadonlyRootfs"],
                "privileged": host["Privileged"], "cap_drop": host["CapDrop"], "cap_add": [],
                "no_new_privileges_configured": True, "memory_bytes": host["Memory"],
                "pids_limit": host["PidsLimit"], "published_ports": 0,
                "owned_state_mount_rw": True, "other_mounts": 0,
                "native_executed": False, "kernel_effects_proven": False})

def retire(marker, state_path_file, out):
    v.require(marker.is_file() and marker.read_text() == "FIXED_GENERATED_FIXTURE_ONLY\n",
              "no fixture ownership marker")
    v.require(state_path_file.is_file(), "missing fixture state path")
    state = Path(state_path_file.read_text().strip())
    v.require(state.parent == Path("/tmp") and state.name.startswith("btse-r50-generated."),
              "unexpected disposable state path")
    v.require(imports.docker("info", "--format", "{{.ServerVersion}}").returncode == 0,
              "daemon unavailable")
    container_absent = container() is None
    state_absent = not os.path.lexists(state)
    tag = imports.inspect(p.TAG)
    if tag is not None:
        v.require(tag["Id"] == v.IMAGE, "foreign tag, no removal")
        imports.docker("image", "rm", p.TAG)
    if imports.inspect(v.IMAGE) is not None:
        imports.docker("image", "rm", v.IMAGE)
    tag_absent = imports.inspect(p.TAG) is None
    image_absent = imports.inspect(v.IMAGE) is None
    write(out, {"classification": "HOSTED_FIXTURE_RETIREMENT_NOT_NATIVE",
                "container_absent": container_absent, "state_absent": state_absent,
                "tag_absent": tag_absent, "image_absent": image_absent,
                "native_executed": False, "global_cleanup_proven": False})
    v.require(all((container_absent, state_absent, tag_absent, image_absent)), "fixture residue")

if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("command", choices=["preflight", "running", "retire"])
    a.add_argument("--marker", type=Path)
    a.add_argument("--state", type=Path)
    a.add_argument("--out", type=Path)
    x = a.parse_args()
    if x.command == "preflight":
        preflight(x.marker)
    elif x.command == "running":
        running(x.state, x.out)
    else:
        retire(x.marker, x.state, x.out)
