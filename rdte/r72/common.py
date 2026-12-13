"""Fixed, generated-only R72 qualification boundaries (no production authority)."""
import os
from pathlib import Path
import re
import socket
import stat
from rdte.r67.functional_trace import POLICY, require

TASKS = (("complete-a", "complete"), ("interrupted", "crash"),
         ("complete-b", "complete"), ("cancelled", "cancel"))
MODES = dict(TASKS)
ATTEMPT = "attempt-one"
DYNAMIC_ID = re.compile(r"job-[0-9]{4}")

def mode_for(task):
    require(type(task) is str, "TASK_NOT_ENROLLED")
    if task in MODES:
        return MODES[task]
    require(os.getenv("BTSE_R76_GENERATED_ONLY") == "1" and
            DYNAMIC_ID.fullmatch(task), "TASK_NOT_ENROLLED")
    return "complete"

def gate(root, source):
    require(os.getenv("BTSE_R72_GENERATED_ONLY") == "1"
            and os.getenv("BTSE_R66_GENERATED_ONLY") == "1"
            and os.getenv("BTSE_R68_STATUS_VIEW") == "1", "GENERATED_GUARD")
    require(type(source) is str and re.fullmatch(r"[a-f0-9]{40}", source)
            and source != "0"*40, "SOURCE_ID_REFUSED")
    require(root.is_absolute() and root.is_dir()
            and root.resolve(strict=True) == root and not root.is_symlink(),
            "ROOT_REFUSED")
    st = root.stat()
    require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700,
            "ROOT_CUSTODY_REFUSED")
    require({n for _, n in socket.if_nameindex()} == {"lo"}, "NAMESPACE_REFUSED")
    require(len(Path("/proc/net/route").read_text().splitlines()) == 1, "ROUTE_REFUSED")

def policy(seconds=1, log_level="error"):
    require(type(seconds) is int and 1 <= seconds <= 5
            and log_level in ("error", "info", "debug"), "POLICY_REFUSED")
    return dict(POLICY, heartbeat_interval_s=seconds,
                stale_after_s=seconds*3, log_level=log_level)
