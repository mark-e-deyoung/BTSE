#!/usr/bin/env python3
"""Read-only, source-pinned BTSE native-provider preflight.

Reviews *public* Agent Dispatch registry/target/executor source at one exact
historical commit. Never registers providers, provisions a guest, checks a real
credential, attempts transport, or creates authorization. Existing #987 remains
HELD. R51/R56 candidate IDs are references, not bytes validated by this tool.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

UPSTREAM_COMMIT = "b82f998abb2596e99b2ab5f8cdca22d53ec84c3f"
PINS = {
    "config/truenas-capsule-providers.json": "58a5ef457e1e86c7b8b15421dbd6da3d1c2d7623",
    "config/truenas-rdte-targets.json": "cccf012e251fcce414fa7faaec7d7d13a3ebce06",
    "scripts/truenas_existing_probe_capsule_executor.py": "45e45dc4180c8cf571df524221a8021957ccd7f1",
}
TARGET = "25.10.7"
MIDDLEWARE = "8ede398839710e56893d88ce85088139d8fab18e"
PROFILE_BLOB = "1320cc849a9cc1e7ff6bd78989fc0e4708397248"
PROVIDER = "btse-t6"
CANDIDATE = {
    "source_sha": "13f4591386148c39e1df92b728f45ff696c4371e",
    "original_artifact_id": 16503231250,
    "original_zip_sha256": "b208b68570bf858bda1214c8223be4595da7c208b8fba663e20ee07c8f3d5664",
    "closed_docker_tar_sha256": "d950cd6210b22c41a0483c45daff402d21cf71015ac6a4ee8123e1a1e94863fc",
    "image_id": "sha256:498074d85c9f050b0551fcc221ccd75f9e5c15855510640ffd2e1bc65ba0973c",
}
MAX_SOURCE_BYTES = 256 * 1024


class SourceRefusal(Exception):
    """Finite, sanitized source/capability refusal."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise SourceRefusal(code)


def git_blob(data: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def read_pinned(root: Path, relative: str) -> bytes:
    require(relative in PINS, "SOURCE_PATH_UNREVIEWED")
    path = root / relative
    require(not path.is_symlink() and path.is_file(), "SOURCE_NOT_REGULAR")
    require(0 < path.stat().st_size <= MAX_SOURCE_BYTES, "SOURCE_SIZE_REFUSED")
    data = path.read_bytes()
    require(len(data) <= MAX_SOURCE_BYTES and git_blob(data) == PINS[relative],
            "SOURCE_PIN_MISMATCH")
    return data


def decode(raw: bytes) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "DUPLICATE_JSON_KEY")
            result[key] = value
        return result

    def reject_constant(_):
        raise SourceRefusal("NONFINITE_JSON")

    try:
        data = json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise SourceRefusal("MALFORMED_JSON") from error
    require(type(data) is dict, "EXPECTED_JSON_OBJECT")
    return data


def registered_ids(registry: dict) -> set[str]:
    require(registry.get("schema") == "truenas-capsule-providers/v1",
            "REGISTRY_SCHEMA_MISMATCH")
    providers = registry.get("providers")
    require(type(providers) is list, "PROVIDER_ARRAY_MISSING")
    ids = []
    for row in providers:
        require(type(row) is dict and type(row.get("id")) is str and
                0 < len(row["id"]) <= 80, "INVALID_PROVIDER_ENTRY")
        ids.append(row["id"])
        # A matching identifier alone is not a reviewed BTSE product provider.
        # This is only metadata shape, never proof that the probe exists.
        if row["id"] == PROVIDER:
            require(row.get("kind") == "foundry-product" and
                    row.get("product") == "btse" and
                    row.get("existing_selector") == "btse" and
                    row.get("probe") == "scripts/truenas_middleware_btse_t6_probe.py" and
                    row.get("control_artifact") == "btse-t6-control",
                    "BTSE_PROVIDER_ENTRY_UNREVIEWED")
    require(len(ids) == len(set(ids)), "DUPLICATE_PROVIDER")
    return set(ids)


def executor_ids(source: bytes) -> set[str]:
    try:
        tree = ast.parse(source.decode("utf-8"))
        definitions = []
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "PROVIDER_PORT_ARGS"
                for t in node.targets
            ):
                definitions.append(ast.literal_eval(node.value))
    except (ValueError, SyntaxError, UnicodeError, RecursionError) as error:
        raise SourceRefusal("EXECUTOR_SOURCE_REFUSED") from error
    require(len(definitions) == 1 and type(definitions[0]) is dict,
            "EXECUTOR_PROVIDER_MAP_ABSENT")
    mapping = definitions[0]
    require(all(type(k) is str and type(v) is dict for k, v in mapping.items()),
            "EXECUTOR_PROVIDER_MAP_INVALID")
    return set(mapping)


def target_entry(targets: dict) -> dict:
    require(targets.get("schema") == "gha-kvm-truenas-targets/v1",
            "TARGET_REGISTRY_SCHEMA_MISMATCH")
    entries = targets.get("targets")
    require(type(entries) is list, "TARGET_ARRAY_MISSING")
    hits = [t for t in entries if type(t) is dict and t.get("version") == TARGET]
    require(len(hits) == 1, "TARGET_VERSION_AMBIGUOUS_OR_ABSENT")
    target = hits[0]
    require(target.get("middleware_commit") == MIDDLEWARE and
            target.get("foundry_profile_blob") == PROFILE_BLOB and
            target.get("system_version") == "TrueNAS-" + TARGET,
            "TARGET_IDENTITY_DRIFT")
    return target


def evaluate(registry: dict, targets: dict, executor_map: set[str]) -> dict:
    """Static dependencies only; even a complete map cannot claim admission."""
    found = registered_ids(registry)
    target_entry(targets)
    require(type(executor_map) is set and all(type(x) is str for x in executor_map),
            "EXECUTOR_MAP_INVALID")
    rows = [
        {"gate": "TARGET_SOURCE", "state": "SOURCE_MATCH", "reason": "PINNED_SOURCE_METADATA"},
        {"gate": "PROVIDER_REGISTRY", "state": "SOURCE_MATCH" if PROVIDER in found else "HELD",
         "reason": "REGISTERED_SOURCE_ENTRY" if PROVIDER in found else "BTSE_PROVIDER_NOT_REGISTERED"},
        {"gate": "EXECUTOR_DISPATCH", "state": "SOURCE_MATCH" if PROVIDER in executor_map else "HELD",
         "reason": "DISPATCH_MAP_ENTRY_ONLY" if PROVIDER in executor_map else "BTSE_EXECUTOR_NOT_BOUND"},
    ]
    for gate, reason in [
        ("NATIVE_INGRESS", "REVIEWED_GUEST_LOCAL_TRANSPORT_REQUIRED"),
        ("FOUNDRY_CONTROL", "INDEPENDENT_NATIVE_APPS_LIFECYCLE_REQUIRED"),
        ("TRUSTED_ATTEMPT", "COORDINATOR_MANIFEST_AND_CLAIM_REQUIRED"),
        ("NATIVE_RETIREMENT", "INDEPENDENT_OWNED_CLEANUP_WITNESS_REQUIRED"),
        ("NATIVE_HEALTH", "INDEPENDENT_RESOURCE_AND_PLATFORM_WITNESS_REQUIRED"),
        ("AUTHORITY", "COORDINATOR_HAS_NOT_ADMITTED_REQUEST"),
    ]:
        rows.append({"gate": gate, "state": "UNKNOWN", "reason": reason})
    return {
        "schema": "btse-r60-native-provider-source-gate/v1",
        "classification": "HELD_SOURCE_REVIEW_ONLY",
        "upstream_commit": UPSTREAM_COMMIT,
        "source_blobs": PINS,
        "target_version": TARGET,
        "candidate_reference": CANDIDATE,
        "candidate_archive_bytes_reverified": False,
        "native_executed": False,
        "provider_admitted": False,
        "production_ready": False,
        "apply_authorized": False,
        "automatic_actions_allowed": False,
        "rows": rows,
        "missing_or_unverified": [r["gate"] for r in rows if r["state"] != "SOURCE_MATCH"],
    }


def inspect(root: Path) -> dict:
    registry = decode(read_pinned(root, "config/truenas-capsule-providers.json"))
    targets = decode(read_pinned(root, "config/truenas-rdte-targets.json"))
    executor = read_pinned(root, "scripts/truenas_existing_probe_capsule_executor.py")
    return evaluate(registry, targets, executor_ids(executor))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-ad-root", type=Path, required=True,
                        help="Checkout of exact public Agent Dispatch commit")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = inspect(args.public_ad_root)
        require(not args.out.exists() and not args.out.is_symlink(), "OUTPUT_EXISTS")
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n",
                            encoding="utf-8")
    except (OSError, SourceRefusal) as error:
        code = str(error) if isinstance(error, SourceRefusal) else "SOURCE_IO_REFUSED"
        print(code, file=sys.stderr)
        return 2
    print(report["classification"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
