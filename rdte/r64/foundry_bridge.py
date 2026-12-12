#!/usr/bin/env python3
"""Source-pinned *consumer* of Foundry's shared event producer and receiver.

R64 is a public synthetic hosted integration test. The W3C-shaped identities
are generated test IDs, not real native assignment, admission or attestation.
Foundry owns event semantics; this file never reimplements its producer/Trace.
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

from rdte.r62 import provider_witness

FOUNDRY_COMMIT = "e9bdcb8daa5317aa582361f07d15c219c0bb15b5"
PINS = {
    "tools/foundry_operation_events.py": "0abd31b6a6fb0f3264ab7eba1f324b83f190ce48",
    "tools/foundry_operation_trace.py": "ee7dcd82d43df535dd209ec32ae4def757486aa6",
}
R62_SOURCE_SHA = "b0edbe250597100b1e94a0d92a6eeae02bbb539f"
TARGET_VERSION = "TrueNAS-25.10.7"
MANIFEST = "c" * 64
MAX_TOOL_BYTES = 64 * 1024
POLICY = {
    "log_level": "error",
    "log_interval_s": 1,
    "event_detail": "minimal",
    "event_interval_s": 1,
    "heartbeat_interval_s": 1,
    "heartbeat_detail": "detailed",
    "stale_after_s": 3,
}
ROLES = (("admission", "control"), ("executor", "observer"),
         ("runtime", "worker"), ("reconciler", "validator"))


class BridgeRefusal(ValueError):
    pass


def require(ok: bool, code: str) -> None:
    if not ok:
        raise BridgeRefusal(code)


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha(obj: object) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


def source(root: Path):
    root = Path(root)
    require(root.is_dir() and not root.is_symlink(), "FOUNDRY_ROOT_REFUSED")
    for rel, expected in PINS.items():
        path = root / rel
        require(path.is_file() and not path.is_symlink(), "FOUNDRY_SOURCE_NOT_REGULAR")
        blob = path.read_bytes()
        require(0 < len(blob) <= MAX_TOOL_BYTES and
                hashlib.sha1(b"blob " + str(len(blob)).encode() + b"\0" + blob).hexdigest() == expected,
                "FOUNDRY_SOURCE_PIN_MISMATCH")
    tools = str(root / "tools")
    if tools not in sys.path:
        sys.path.insert(0, tools)
    producer = importlib.import_module("foundry_operation_events")
    receiver = importlib.import_module("foundry_operation_trace")
    # Imports are not authority. Require Python actually imported the pinned
    # bytes; prevent an earlier unrelated module with the same name winning.
    require(Path(producer.__file__).resolve() == (root / "tools/foundry_operation_events.py").resolve() and
            Path(receiver.__file__).resolve() == (root / "tools/foundry_operation_trace.py").resolve(),
            "FOUNDRY_MODULE_SHADOW_REFUSED")
    require(producer.SCHEMA == "foundry-operation-event/v1", "FOUNDRY_SCHEMA_DRIFT")
    return producer, receiver


def token(text: str, length: int) -> str:
    return hashlib.sha256(("btse-r64:" + text).encode("utf-8")).hexdigest()[:length]


def contexts(work: str = "btse-synthetic", attempt: str = "first") -> list[dict]:
    require(isinstance(work, str) and work.isascii() and 1 <= len(work) <= 64 and
            all(ch.islower() or ch.isdigit() or ch in "_-" for ch in work),
            "WORK_INPUT_REFUSED")
    require(isinstance(attempt, str) and attempt.isascii() and 1 <= len(attempt) <= 32 and
            all(ch.islower() or ch.isdigit() or ch in "_-" for ch in attempt),
            "ATTEMPT_INPUT_REFUSED")
    op = token("operation:" + work, 32)
    trace = token("trace:" + work + ":" + attempt, 32)
    attempt_id = token("attempt:" + work + ":" + attempt, 32)
    # This is explicitly a synthetic *hosted* assignment identity, NOT AD's
    # signed admission/lease/claim; it is never exported as native authority.
    assignment = token("hosted-only-assignment:" + work + ":" + attempt, 32)
    target_hash = hashlib.sha256(TARGET_VERSION.encode("ascii")).hexdigest()
    rows: list[dict] = []
    previous_span = None
    for i, (component, role) in enumerate(ROLES):
        span = token(f"span:{work}:{attempt}:{i}", 16)
        rows.append({
            "operation_id": op,
            "attempt_id": attempt_id,
            "assignment_id": assignment,
            "incarnation_id": token(f"incarnation:{work}:{attempt}:{i}", 32),
            "clock_domain_id": token(f"clock:{work}:{attempt}:{i}", 32),
            "trace_id": trace,
            "span_id": span,
            "parent_span_id": previous_span,
            "component": component,
            "role": role,
            "source_sha": R62_SOURCE_SHA,
            "target_sha256": target_hash,
        })
        previous_span = span
    return rows


def graph_checked(rows: list[dict], producer) -> list[dict]:
    require(isinstance(rows, list) and len(rows) == len(ROLES), "GRAPH_INVENTORY_REFUSED")
    prior = None
    for i, row in enumerate(rows):
        producer.validate_context(row)
        require((row["component"], row["role"]) == ROLES[i], "GRAPH_ROLE_REFUSED")
        require(row["parent_span_id"] == prior, "GRAPH_PARENT_REFUSED")
        require(row["source_sha"] == R62_SOURCE_SHA, "GRAPH_SOURCE_REFUSED")
        if i:
            require(all(row[k] == rows[0][k] for k in (
                "operation_id", "trace_id", "attempt_id", "assignment_id",
                "source_sha", "target_sha256")), "GRAPH_IDENTITY_DRIFT")
        prior = row["span_id"]
    return rows


class Ledger:
    """Append-free test receiver; Foundry Trace owns dedup, gaps and freshness."""
    def __init__(self, producer, receiver, rows: list[dict]):
        self.producer, self.receiver = producer, receiver
        self.rows = graph_checked(rows, producer)
        self.trace = receiver.Trace(self.rows, max_events=512)
        self.raw: dict[str, list[bytes]] = {r["span_id"]: [] for r in rows}

    def emitter(self, i: int, policy: dict = POLICY):
        row = self.rows[i]

        def sink(line: str):
            payload = line.encode("utf-8")
            # Receiver-local clock; native effects/origin are not proven by a
            # same-process sink. No callbacks and no private data exported.
            status = self.trace.ingest(payload, time.monotonic_ns(), delivery="live")
            require(status == "ACCEPTED", "FOUNDY_LIVE_INGEST_REFUSED")
            self.raw[row["span_id"]].append(payload)

        return self.producer.Emitter(row, policy, sink)

    def report(self) -> dict:
        value = self.trace.project(time.monotonic_ns())
        require(value["origin_attested"] is False and
                value["effects_verified"] is False and
                value["admission_inferred"] is False and
                value["retry_authorized"] is False, "FOUNDRY_AUTHORITY_PROMOTION_REFUSED")
        require(all(r["continuity"] == "CONTIGUOUS" for r in value["streams"]),
                "FOUNDRY_STREAM_DISCONTINUITY")
        return value


def _child(argv: list[str], observer, *, deadline_s: float = 20) -> dict:
    require(deadline_s > 0 and deadline_s <= 30, "CHILD_BUDGET_REFUSED")
    # Known finite executable; no shell, arbitrary action, network or real data.
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
    except OSError as exc:
        raise BridgeRefusal("HOSTED_INGRESS_UNAVAILABLE") from exc
    start = time.monotonic()
    try:
        while proc.poll() is None:
            # Observer heartbeat is not a worker heartbeat or evidence of
            # progress; it is only a same-host subprocess observation.
            observer.heartbeat("runtime_realization")
            if time.monotonic() - start > deadline_s:
                proc.kill()
                raise BridgeRefusal("HOSTED_INGRESS_DEADLINE")
            time.sleep(.03)
        output, stderr = proc.communicate(timeout=2)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    require(proc.returncode == 0, "HOSTED_INGRESS_FAILED")
    require(len(output) <= 8192 and len(stderr) <= 8192, "INGRESS_RESPONSE_OVERSIZE")
    try:
        report = json.loads(output)
    except ValueError as exc:
        raise BridgeRefusal("INGRESS_RECEIPT_INVALID") from exc
    require(isinstance(report, dict), "INGRESS_RECEIPT_INVALID")
    return report


def run_hosted(foundry_root: Path, binary: Path, synthetic_source: Path,
               owned_workspace: Path, content_sha256: str,
               endpoint: str, context: dict, *, work: str = "btse-synthetic",
               attempt: str = "first") -> dict:
    """Observe actual R62 Go + actual read-only loopback provider, no native guest."""
    producer, receiver = source(foundry_root)
    rows = contexts(work, attempt)
    ledger = Ledger(producer, receiver, rows)
    require(context.get("manifest_sha256") == MANIFEST and
            context.get("target") == TARGET_VERSION and
            context.get("attempt") == attempt, "PRODUCT_CONTEXT_DRIFT")
    require(Path(binary).is_file() and Path(binary).name == "btse-r62-ingress",
            "UNREVIEWED_INGRESS_EXECUTABLE")
    require(Path(synthetic_source).is_file() and
            Path(owned_workspace).is_dir(), "OWNED_LOCAL_FIXTURE_REQUIRED")
    require(isinstance(content_sha256, str) and len(content_sha256) == 64 and
            all(c in "0123456789abcdef" for c in content_sha256), "BAD_CONTENT_HASH")
    self_receipts: dict[str, Any] = {}
    control = ledger.emitter(0)
    observer = ledger.emitter(1)
    worker = ledger.emitter(2)
    validator = ledger.emitter(3)

    control.event("started", "admission")
    control.event("admission", "admission", outcome="accepted")
    control.event("dispatch", "dispatch", outcome="accepted")
    control.event("terminal", "dispatch", outcome="completed")
    observer.event("started", "runtime_realization")
    try:
        argv = [str(binary), "--source", str(synthetic_source),
                "--workspace", str(owned_workspace), "--attempt", attempt,
                "--sha256", content_sha256,
                "--manifest-sha256", MANIFEST, "--max-bytes", "4096"]
        result = _child(argv, observer)
        require(result.get("sha256") == content_sha256 and
                result.get("manifest_sha256") == MANIFEST and
                result.get("attempt") == attempt and
                result.get("native_executed") is False and
                result.get("provider_admitted") is False and
                result.get("apply_authorized") is False, "INGRESS_RECEIPT_SCOPE_REFUSED")
        observer.event("evidence", "qualification", evidence_sha256=sha(result))
        rechecked = _child(argv + ["--verify-only"], observer)
        require(rechecked.get("idempotent") is True and
                rechecked.get("bytes") == result.get("bytes") and
                rechecked.get("sha256") == content_sha256,
                "INGRESS_READBACK_REFUSED")
        observer.event("verification", "qualification", outcome="verified",
                       evidence_sha256=sha(rechecked))
        observer.event("terminal", "qualification", outcome="completed")
        self_receipts["ingress"] = result
        self_receipts["readback"] = rechecked
    except Exception:
        observer.event("terminal", "qualification", outcome="failed", code="unexpected_error")
        raise

    worker.event("started", "runtime_realization")

    class InstrumentedReader(provider_witness.LoopbackObservation):
        def call(self, method, params):
            result = super().call(method, params)
            # This pulse is explicitly emitted by the executing provider
            # observer after *actual* bounded read-only RPC work returns.
            # Not a remote TrueNAS worker pulse.
            worker.heartbeat("runtime_realization")
            worker.event("progress", "runtime_realization",
                         evidence_sha256=sha({"method": method, "response": result}))
            return result

    try:
        provider_receipt = provider_witness.evaluate(context, InstrumentedReader(endpoint))
        require(provider_receipt["classification"] == "HOSTED_MODEL_ONLY_NOT_NATIVE" and
                provider_receipt["native_executed"] is False and
                provider_receipt["authority_satisfied"] is False, "PROVIDER_SCOPE_REFUSED")
        worker.event("verification", "qualification", outcome="verified",
                     evidence_sha256=sha(provider_receipt))
        worker.event("terminal", "qualification", outcome="completed")
        self_receipts["provider"] = provider_receipt
    except Exception:
        worker.event("terminal", "qualification", outcome="failed", code="unexpected_error")
        raise

    validator.event("started", "reconciliation")
    for r in (result, rechecked, provider_receipt):
        validator.event("evidence", "reconciliation", evidence_sha256=sha(r))
    validator.event("reconciliation", "reconciliation", outcome="completed")
    validator.event("terminal", "reconciliation", outcome="completed")
    project = ledger.report()
    require(project["streams"][2]["progress_digest"] is not None, "WORKER_PROGRESS_NOT_OBSERVED")
    require(len(ledger.raw[rows[1]["span_id"]]) > 1 and
            len(ledger.raw[rows[2]["span_id"]]) > 1, "MISSING_PRODUCER_EVENTS")
    return {
        "schema": "btse-r64-foundry-consumer/v1",
        "classification": "HOSTED_SHARED_FOUNDRY_TRACE_NOT_NATIVE",
        "source_commit": FOUNDRY_COMMIT,
        "source_blobs": PINS,
        "source_public_btse": R62_SOURCE_SHA,
        "work": work, "attempt": attempt,
        "source_boundary": "synthetic-hosted-only",
        "native_admission": False,
        "native_verified": False,
        "operator_effect_authorized": False,
        "foundry_projection": project,
        "receipt_hashes": {key: sha(value) for key, value in self_receipts.items()},
        "provider_readonly_methods": provider_receipt["requested_methods"],
        "raw_events": {row["component"]: [a.decode("utf-8") for a in ledger.raw[row["span_id"]]]
                       for row in rows},
    }
