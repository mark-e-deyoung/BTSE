#!/usr/bin/env python3
"""R67 product-side *consumer* of canonical Foundry operations, with real R66 work.

All peers, grants and task data are generated on isolated public GHA.
Foundry owns event transport semantics; R26 owns task journal state. This code
is neither a new scheduler nor a native TrueNAS/HLIB/SupraGateway adapter.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

FOUNDRY_REV = "add46309865bb630c5ab273fffe8a5576b89b615"
FOUNDRY_BLOBS = {
    "foundry_operation_events.py": "fdf6021adfdb3e06b5a7482e2c8e40032a03da9a",
    "foundry_operation_trace.py": "99ce11a5df918e8c7a81cc68eb6e56d14be54491",
    "foundry_operation_journal.py": "d724c6bca4abc74a8a9179999d117c550dae8320",
}
R66_DONOR = "fc34b965751feb89770ec9971a6864f51d8e4567"
COMPONENTS = (("admission", "control"), ("executor", "observer"),
              ("runtime", "worker"), ("reconciler", "validator"))
SCOPE = "HOSTED_GENERATED_ONLY_NOT_NATIVE"
POLICY = {
    "heartbeat_interval_s": 1,
    "stale_after_s": 3,
    "heartbeat_detail": "detailed",
    "log_level": "error",
    "event_detail": "minimal",
    "log_interval_s": 1,
    "event_interval_s": 1,
}


class Refused(ValueError):
    pass


def require(ok: bool, code: str):
    if not ok:
        raise Refused(code)


def blob_id(contents: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(contents)).encode() + b"\0" + contents).hexdigest()


def upstream(root: Path):
    root = Path(root)
    require(root.is_absolute() and root.is_dir() and not root.is_symlink(),
            "UNTRUSTED_FOUNDRY_ROOT")
    tools = root / "tools"
    require(tools.is_dir() and not tools.is_symlink(), "UNTRUSTED_FOUNDRY_ROOT")
    for name, expected in FOUNDRY_BLOBS.items():
        path = tools / name
        require(path.is_file() and not path.is_symlink()
                and blob_id(path.read_bytes()) == expected,
                "FOUNDRY_BLOB_DRIFT")
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    ev = importlib.import_module("foundry_operation_events")
    tr = importlib.import_module("foundry_operation_trace")
    jo = importlib.import_module("foundry_operation_journal")
    for module, name in ((ev, "foundry_operation_events.py"),
                         (tr, "foundry_operation_trace.py"),
                         (jo, "foundry_operation_journal.py")):
        require(Path(module.__file__).resolve() == (tools / name).resolve(),
                "FOUNDRY_MODULE_SHADOW")
    require(ev.SCHEMA == "foundry-operation-event/v1" and
            jo.SCHEMA == "foundry-operation-journal/v1", "FOUNDRY_SCHEMA_DRIFT")
    return ev, tr, jo


def token(text: str, width: int) -> str:
    return hashlib.sha256(("btse-r67:" + text).encode()).hexdigest()[:width]


def identities(work: str, attempt: str, ev, *, source_sha=R66_DONOR) -> list[dict]:
    require(type(work) is str and type(attempt) is str and
            1 <= len(work) <= 64 and 1 <= len(attempt) <= 32 and
            all(x.isascii() and (x.islower() or x.isdigit() or x in "_-")
                for x in work + attempt), "HOSTED_WORK_ID_REFUSED")
    rows = []
    previous = None
    for i, (component, role) in enumerate(COMPONENTS):
        span = token(f"span:{work}:{attempt}:{i}", 16)
        row = {
            "operation_id": token("work:" + work, 32),
            # Preserve the trace across *attempts*, but assign new span and
            # attempt identifiers for every new incarnation.
            "trace_id": token("trace:" + work, 32),
            "attempt_id": token(f"attempt:{work}:{attempt}", 32),
            "assignment_id": token(f"hosted-only-assignment:{work}:{attempt}", 32),
            "incarnation_id": token(f"incarnation:{work}:{attempt}:{i}", 32),
            "clock_domain_id": token(f"clock:{work}:{attempt}:{i}", 32),
            "source_sha": source_sha,
            "target_sha256": hashlib.sha256(b"HOSTED-ISOLATED-LOOPBACK").hexdigest(),
            "span_id": span, "parent_span_id": previous,
            "component": component, "role": role,
        }
        ev.validate_context(row)
        rows.append(row)
        previous = span
    return rows


def digest(doc: Any) -> str:
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


class Recorder:
    """One bounded protected Foundry journal, not another event protocol."""
    def __init__(self, path: Path, contexts: list[dict], ev, jo):
        self.ev, self.jo = ev, jo
        self.contexts = contexts
        self.events = []
        self.journal = jo.Journal.create(path, contexts, max_events=512,
                                          max_records=1024, max_bytes=1024 * 1024)

    def producer(self, i: int):
        def sink(line: str):
            # Capture only after canonical Foundry journal fsync/ACCEPTED.
            raw = line.encode()
            receipt = self.journal.ingest(raw, time.monotonic_ns(), delivery="live")
            require(receipt["disposition"] == "ACCEPTED", "FOUNDY_EVENT_REFUSED")
            self.events.append(raw)
        return self.ev.Emitter(self.contexts[i], POLICY, sink)

    def close(self):
        self.journal.close()


def run_go(executable: Path, state: Path, manifest: Path, stage: Path,
           command: str, *, attempt: int = 0, success=True,
           request: str = "r67-functional", epoch: int = 1):
    require(executable.is_absolute() and executable.name == "btse-r66-control"
            and executable.is_file(), "R66_BINARY_REFUSED")
    require(os.getenv("BTSE_R66_GENERATED_ONLY") == "1", "SYNTHETIC_GUARD_REFUSED")
    argv = [str(executable), "--op", command, "--state-dir", str(state),
            "--manifest", str(manifest), "--request", request,
            "--epoch", str(epoch), "--attempt", str(attempt), "--stage", str(stage)]
    p = subprocess.run(argv, capture_output=True, text=True, timeout=15, check=False)
    require(len(p.stdout) <= 4096 and len(p.stderr) <= 4096, "GO_RECEIPT_OVERSIZE")
    if not success:
        require(p.returncode != 0 and not p.stdout.strip(),
                "UNEXPECTED_GO_EFFECT")
        return {"rejected": True}
    require(p.returncode == 0, "GO_CONTROL_REFUSED")
    doc = json.loads(p.stdout)
    require(type(doc) is dict and doc.get("synthetic_only") is True
            and doc.get("native_executed") is False
            and doc.get("authority_admitted") is False
            and doc.get("auto_retry_authorized") is False,
            "GO_SCOPE_ESCALATION")
    return doc


def functional(root: Path, foundry_root: Path, executable: Path):
    """Actual R65 peer transfer joined to Go R26 journal and Foundry custody."""
    from rdte.r65.test_full_transfer import fixture_files, manifest as gen_manifest, run_loopback
    require(root.is_absolute() and root.is_dir() and not root.is_symlink(),
            "WORK_ROOT_REFUSED")
    ev, tr, jo = upstream(foundry_root)
    work, attempt = "btse-synthetic-functional", "attempt-one"
    rows = identities(work, attempt, ev)
    files = fixture_files()
    spec, raw, _ = gen_manifest(files)
    source = root / "manifest.json"
    source.write_text(json.dumps(spec, sort_keys=True) + "\n")
    state, owned = root / "state", root / "work"
    state.mkdir()
    owned.mkdir()
    stage = owned / "staging"
    ledger_path = root / "foundry-events.jsonl"
    record = Recorder(ledger_path, rows, ev, jo)
    ctl, observer, worker, validator = [record.producer(i) for i in range(4)]
    receipts: dict[str, dict] = {}
    finished = False
    try:
        ctl.event("started", "admission")
        prepare = run_go(executable, state, source, stage, "prepare")
        require(prepare["state"] == "QUEUED", "PREPARE_STATE_DRIFT")
        ctl.event("admission", "admission", outcome="accepted",
                  evidence_sha256=digest(prepare))
        claim = run_go(executable, state, source, stage, "claim")
        require(claim["state"] == "RUNNING" and claim["attempt"] == 1,
                "CLAIM_STATE_DRIFT")
        ctl.event("dispatch", "dispatch", outcome="accepted",
                  evidence_sha256=digest(claim))
        ctl.event("terminal", "dispatch", outcome="completed")
        observer.event("started", "runtime_realization")
        # A local health observation of process scheduling is not a worker
        # heartbeat and cannot authorize download or mark verified.
        observer.heartbeat("runtime_realization")
        worker.event("started", "runtime_realization")
        progresses = []
        def observed_native_pieces(have: int, total: int):
            require(type(have) is int and type(total) is int and
                    0 < have <= total <= 512, "BAD_NATIVE_PROGRESS")
            progresses.append(have)
            if len(progresses) <= 64:
                # The worker emits after actual native libtorrent had-piece
                # evidence; never infer progress from a timer/polling heartbeat.
                worker.heartbeat("runtime_realization")
                worker.event("progress", "runtime_realization", evidence_sha256=
                             digest({"have": have, "total": total,
                                     "info_sha1": spec["info_sha1"]}))
        transfer = run_loopback(owned, files, on_progress=observed_native_pieces)
        require(transfer["classification"] == "HOSTED_REAL_LOOPBACK_FULL_PAYLOAD_NOT_PRODUCT"
                and transfer["local_peer_transfer_witnessed_from_both_sessions"] is True
                and transfer["verified_bytes"] == len(raw),
                "NATIVE_FIXTURE_TRANSFER_REFUSED")
        worker.event("evidence", "qualification", evidence_sha256=digest({
            "staged_sha256": transfer["staged_sha256"], "verified_bytes": transfer["verified_bytes"]}))
        observer.event("evidence", "qualification", evidence_sha256=digest(transfer))
        observer.event("terminal", "qualification", outcome="completed")
        finish = run_go(executable, state, source, stage, "finish", attempt=1)
        require(finish["state"] == "VERIFIED" and
                finish["digest"] == transfer["staged_sha256"], "DURABLE_FINISH_DRIFT")
        worker.event("terminal", "qualification", outcome="completed")
        validator.event("started", "reconciliation")
        reopened = run_go(executable, state, source, stage, "status")
        require(reopened["state"] == "VERIFIED" and
                reopened["attempt"] == 1 and
                reopened["digest"] == transfer["staged_sha256"] and
                reopened["verified_bytes"] == transfer["verified_bytes"],
                "INDEPENDENT_REOPEN_MISMATCH")
        validator.event("verification", "qualification", outcome="verified",
                        evidence_sha256=digest(reopened))
        validator.event("reconciliation", "reconciliation", outcome="completed")
        validator.event("terminal", "reconciliation", outcome="completed")
        cursor = record.journal.cursor()
        projection = record.journal.project(time.monotonic_ns())
        timeline = record.journal.timeline(limit=128)
        require(all(s["continuity"] == "CONTIGUOUS" for s in projection["streams"])
                and all(s["execution_outcome"] == "completed" for s in projection["streams"])
                and projection["origin_attested"] is False
                and projection["effects_verified"] is False
                and projection["admission_inferred"] is False
                and projection["retry_authorized"] is False, "FOUNDRY_SCOPE_DRIFT")
        require(cursor["records"] == len(record.events)
                and len(timeline["records"]) == len(record.events),
                "EVENT_JOURNAL_GAP")
        receipts = {"prepare": prepare, "claim": claim, "finish": finish,
                    "reopened": reopened, "transfer": transfer}
        finished = True
    finally:
        record.close()
    # Only an externally held exact tail anchor may authorize historical
    # readback after restart; local fsync and digest are not origin attestation.
    with jo.Journal.resume(ledger_path, rows, cursor) as historical:
        replay = historical.project(time.monotonic_ns())
        historical_timeline = historical.timeline(limit=128)
    require(finished and replay["origin_attested"] is False and
            replay["effects_verified"] is False and
            len(historical_timeline["records"]) == len(record.events),
            "EVENT_RESTART_REPLAY_DRIFT")
    result = {
        "schema": "btse-r67-hosted-functional-trace/v1",
        "classification": "HOSTED_R26_REAL_TRANSFER_AND_SHARED_FOUNDRY_CUSTODY_NOT_NATIVE",
        "source_r66": R66_DONOR, "source_foundry": FOUNDRY_REV,
        "work_id": rows[0]["operation_id"], "attempt_id": rows[0]["attempt_id"],
        "trace_id": rows[0]["trace_id"], "assignment_authority": "HOSTED_FIXTURE_ONLY",
        "staged_sha256": transfer["staged_sha256"],
        "verified_bytes": transfer["verified_bytes"],
        "piece_count": transfer["piece_count"],
        "native_progress_samples": len(progresses),
        "task_terminal": reopened["state"],
        "journal_cursor": cursor,
        "event_count": len(record.events),
        "producer_kinds": [(s["component"], s["role"]) for s in rows],
        "foundry_live_projection": projection,
        "foundry_replay_projection": replay,
        "origin_attested": False, "effects_verified_independently_on_native": False,
        "native_admission": False, "retry_authorized": False,
        "hlib_grant_proven": False, "gateway_egress_proven": False,
        "production_ready": False,
    }
    out = os.getenv("BTSE_R67_EVIDENCE_DIR")
    if out:
        target = Path(out)
        require(target.is_absolute() and target.is_dir() and not target.is_symlink(),
                "EVIDENCE_DIR_REFUSED")
        (target / "trace.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
        (target / "events.jsonl").write_bytes(b"".join(record.events))
    return result
