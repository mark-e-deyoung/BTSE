#!/usr/bin/env python3
"""Read-only BTSE provider *observation-contract* executable for loopback fixtures.

The wire format here is intentionally a local JSON-RPC test double, NOT the
TrueNAS DDP/WebSocket transport. No native probe/provider registration/admission
is asserted. Calls only four method names used by existing native probes.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

SCHEMA = "btse-r62-observation-context/v1"
REPORT = "btse-r62-provider-observation/v1"
METHODS = frozenset(("system.version", "app.query", "filesystem.stat", "core.get_jobs"))
SHA = re.compile(r"^[0-9a-f]{64}$")
ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
MAX_RESPONSE = 32768
MAX_CONTEXT = 8192


class Refusal(Exception):
    pass


def require(ok: bool, code: str) -> None:
    if not ok:
        raise Refusal(code)


def unique_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def finite_only(_):
    raise Refusal("NONFINITE_JSON")


def loads(raw: bytes) -> dict:
    try:
        doc = json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=finite_only)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise Refusal("BAD_JSON") from exc
    require(type(doc) is dict, "EXPECTED_OBJECT")
    return doc


def load_context(path: Path) -> dict:
    require(not path.is_symlink() and path.is_file(), "CONTEXT_NOT_REGULAR")
    require(0 < path.stat().st_size <= MAX_CONTEXT, "CONTEXT_SIZE_REFUSED")
    return context_checked(loads(path.read_bytes()))


def context_checked(doc: dict) -> dict:
    require(doc.get("schema") == SCHEMA, "BAD_CONTEXT_SCHEMA")
    require(doc.get("target") == "TrueNAS-25.10.7", "TARGET_DRIFT")
    require(doc.get("phase") in ("RUNNING", "RETIRED"), "INVALID_PHASE")
    require(type(doc.get("attempt")) is str and ID.fullmatch(doc["attempt"]), "BAD_ATTEMPT")
    require(type(doc.get("app_name")) is str and ID.fullmatch(doc["app_name"]), "BAD_APP_NAME")
    require(type(doc.get("dataset")) is str and
            re.fullmatch(r"rdtepool/[a-z0-9][a-z0-9_-]{0,63}", doc["dataset"]),
            "BAD_DATASET")
    require(type(doc.get("manifest_sha256")) is str and SHA.fullmatch(doc["manifest_sha256"]),
            "BAD_MANIFEST")
    require(type(doc.get("image_id")) is str and doc["image_id"].startswith("sha256:") and
            SHA.fullmatch(doc["image_id"][7:]), "BAD_IMAGE_ID")
    return doc


def address(endpoint: str) -> int:
    try:
        parsed = urlsplit(endpoint)
        port = parsed.port
    except ValueError as exc:
        raise Refusal("BAD_ENDPOINT") from exc
    require(parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
            and parsed.username is None and parsed.password is None
            and parsed.path == "/fixture-rpc" and parsed.query == ""
            and parsed.fragment == "" and port is not None and 1 <= port <= 65535,
            "NON_LOOPBACK_ENDPOINT_REFUSED")
    return port


class LoopbackObservation:
    def __init__(self, endpoint: str):
        self.port = address(endpoint)
        self.sequence = 0
        self.methods: list[str] = []

    def call(self, method: str, params: list) -> object:
        require(method in METHODS, "METHOD_NOT_READ_ONLY")
        self.sequence += 1
        self.methods.append(method)
        payload = json.dumps({"jsonrpc": "2.0", "id": self.sequence, "method": method,
                              "params": params}, sort_keys=True).encode("utf-8")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
        try:
            conn.request("POST", "/fixture-rpc", body=payload,
                         headers={"Content-Type": "application/json"})
            res = conn.getresponse()
            raw = res.read(MAX_RESPONSE + 1)
            require(res.status == 200 and len(raw) <= MAX_RESPONSE, "RPC_RESPONSE_REFUSED")
            doc = loads(raw)
            require(doc.get("jsonrpc") == "2.0" and type(doc.get("id")) is int
                    and doc["id"] == self.sequence and "result" in doc
                    and "error" not in doc, "RPC_ENVELOPE_REFUSED")
            return doc["result"]
        except (OSError, TimeoutError, http.client.HTTPException) as exc:
            raise Refusal("LOOPBACK_RPC_UNAVAILABLE") from exc
        finally:
            conn.close()


def evaluate(context: dict, reader: LoopbackObservation) -> dict:
    ctx = context_checked(context)
    version = reader.call("system.version", [])
    require(version == ctx["target"], "PLATFORM_VERSION_MISMATCH")

    app_rows = reader.call("app.query", [[["id", "=", ctx["app_name"]]]])
    require(type(app_rows) is list and len(app_rows) <= 1, "APP_QUERY_AMBIGUOUS")
    dataset = reader.call("filesystem.stat", ["/mnt/" + ctx["dataset"]])
    require(type(dataset) is dict, "STORAGE_WITNESS_MISSING")
    job = reader.call("core.get_jobs", [[["id", "=", 1]], {"get": True}])
    require(type(job) is dict, "JOB_WITNESS_MISSING")
    require(job.get("attempt") == ctx["attempt"] and job.get("state") == "SUCCESS"
            and type(job.get("id")) is int and job["id"] > 0, "JOB_ATTEMPT_NOT_BOUND")
    phase = ctx["phase"]
    if phase == "RUNNING":
        require(len(app_rows) == 1 and type(app_rows[0]) is dict, "APP_MISSING")
        app = app_rows[0]
        require(app.get("name") == ctx["app_name"] and app.get("state") == "RUNNING" and
                app.get("image_id") == ctx["image_id"] and
                app.get("attempt") == ctx["attempt"], "RUNTIME_IDENTITY_DRIFT")
        workload = app.get("active_workloads")
        require(type(workload) is dict and type(workload.get("containers")) is int and
                workload["containers"] > 0, "RUNTIME_NOT_HEALTHY")
        require(dataset.get("path") == "/mnt/" + ctx["dataset"] and
                dataset.get("dataset") == ctx["dataset"] and
                dataset.get("exists") is True and dataset.get("type") == "DIRECTORY"
                and dataset.get("attempt") == ctx["attempt"], "STORAGE_IDENTITY_DRIFT")
        require(job.get("method") == "app.create", "JOB_PHASE_DRIFT")
        gates = {"runtime": "FIXTURE_MATCH", "storage": "FIXTURE_MATCH",
                 "retirement": "UNKNOWN", "platform_health": "UNKNOWN"}
    else:
        require(app_rows == [], "APP_RESIDUE")
        require(dataset.get("path") == "/mnt/" + ctx["dataset"] and
                dataset.get("dataset") == ctx["dataset"] and
                dataset.get("exists") is False and
                dataset.get("attempt") == ctx["attempt"], "STORAGE_RESIDUE_OR_IDENTITY_DRIFT")
        require(job.get("method") == "app.delete", "JOB_PHASE_DRIFT")
        gates = {"runtime": "FIXTURE_ABSENT", "storage": "FIXTURE_ABSENT",
                 "retirement": "FIXTURE_MATCH", "platform_health": "UNKNOWN"}
    return {
        "schema": REPORT,
        "classification": "HOSTED_MODEL_ONLY_NOT_NATIVE",
        "target": ctx["target"],
        "phase": phase,
        "attempt": ctx["attempt"],
        "manifest_sha256": ctx["manifest_sha256"],
        "image_id": ctx["image_id"],
        "requested_methods": list(reader.methods),
        "witness_gates": gates,
        "native_executed": False,
        "provider_registered": False,
        "authority_satisfied": False,
        "apply_authorized": False,
        "source_delivery_observer_freshness": "UNKNOWN",
        "trusted_independent_native_witnesses": "UNKNOWN",
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--context", type=Path, required=True)
    p.add_argument("--endpoint", required=True, help="http://127.0.0.1:PORT/fixture-rpc only")
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args(argv)
    try:
        require(not a.out.exists() and not a.out.is_symlink(), "OUTPUT_EXISTS")
        ctx = load_context(a.context)
        result = evaluate(ctx, LoopbackObservation(a.endpoint))
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with a.out.open("x", encoding="utf-8") as f:
            json.dump(result, f, sort_keys=True, indent=2)
            f.write("\n")
        print(result["classification"])
        return 0
    except (OSError, Refusal) as exc:
        print(str(exc) if isinstance(exc, Refusal) else "PROVIDER_OBSERVATION_IO_REFUSED",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
