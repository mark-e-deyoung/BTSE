"""Actual child-owned generated-only R65 execution and canonical Foundry stream."""
import argparse
import os
from pathlib import Path
import sys
import time
from rdte.r67.functional_trace import digest, identities, upstream
from rdte.r72.common import ATTEMPT, MODES, gate, policy, mode_for

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--foundry", type=Path, required=True)
    p.add_argument("--source", required=True)
    p.add_argument("--task", required=True)
    p.add_argument("--heartbeat", type=int, required=True)
    p.add_argument("--log-level", required=True)
    p.add_argument("--lease-fd",type=int,default=None)
    a = p.parse_args()
    gate(a.root, a.source)
    mode = mode_for(a.task)
    if a.lease_fd is not None:
        from rdte.r75.custody import validate_lease
        validate_lease(a.root.parent.parent,a.lease_fd)
    ev, _, _ = upstream(a.foundry)
    ctx = identities(a.task, ATTEMPT, ev, source_sha=a.source)[2]
    emitter = ev.Emitter(ctx, policy(a.heartbeat, a.log_level),
                         lambda line: (sys.stdout.write(line), sys.stdout.flush()))
    emitter.event("started", "runtime_realization")
    # Explicit bounded fixture hold BEFORE actual peer activity, not fabricated progress.
    emitter.event("waiting","waiting",outcome="waiting")
    emitter.heartbeat("waiting")
    until=time.monotonic()+2*a.heartbeat+0.15
    while time.monotonic()<until:
        time.sleep(0.05)
        emitter.heartbeat("waiting")
    emitter.event("phase_enter","runtime_realization")
    try:
        from rdte.r65.test_full_transfer import fixture_files, manifest, run_loopback
        files = fixture_files()
        spec, _, _ = manifest(files)
        hold = os.getenv("BTSE_FIXTURE_CANCEL_WINDOW") == "1" and a.task == "job-0001"
        def progress(have, total):
            nonlocal hold
            emitter.event("progress", "runtime_realization",
                          evidence_sha256=digest({"have":have,"total":total,"info_sha1":spec["info_sha1"]}))
            # Keep the generated test worker alive after its first real progress event.
            if hold:
                hold = False
                deadline = time.monotonic() + 4
                while time.monotonic() < deadline:
                    time.sleep(0.05)
                    emitter.heartbeat("runtime_realization")
        report = run_loopback(a.root, files, on_progress=progress,
            on_poll=lambda: emitter.heartbeat("runtime_realization"),
            fixture_upload_limit=256*1024,
            fixture_piece_window=None if mode=="complete" else 2)
        emitter.event("evidence", "qualification", evidence_sha256=digest({
            "verified_bytes":report["verified_bytes"],"staged_sha256":report["staged_sha256"]}))
        emitter.event("terminal", "qualification", outcome="completed")
        return 0
    except Exception:
        emitter.event("terminal", "runtime_realization", outcome="failed", code="unexpected_error")
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
