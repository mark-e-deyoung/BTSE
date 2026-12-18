"""Synthetic descriptors and the deterministic fake engine.

S1 is generated-fixtures-only by construction, not by convention: the only
admissible infohash is the domain-separated SHA-1 of a validated synthetic
descriptor (registered at construction or supplied with the request and
checked against the request's infohash/magnet).  There is no path by which
an arbitrary -- let alone real -- infohash, tracker, peer, or payload can
enter, and no code here opens a socket or names a network endpoint.

The fake engine is a test double with a name that says so.  Its records go
through the unchanged S0 validators and claimed-window/budget checks, so it
proves the input/queue plumbing at L0 and nothing about any protocol.
"""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta

from ._s0 import Refusal, canonical_json, format_timestamp, validate_id

DESCRIPTOR_SCHEMA = "btse-s1-synthetic-descriptor/v1"
OBSERVATION_OUTCOMES = ("empty_sample", "peers_seen", "metadata_verified",
                        "timeout_unknown")
MAX_FIXTURE_FILES = 64
MAX_FIXTURE_TOTAL_BYTES = 4_194_304
_DOMAIN = b"btse-s1-synthetic-descriptor/v1\0"
FAKE_ENGINE = {"name": "btse-s1-fake-no-network", "version": "1"}
_FAKE_SOURCE_SHA = hashlib.sha1(b"btse-s1-fake-engine").hexdigest()


def _invalid(reason: str, message: str = "") -> Refusal:
    return Refusal("INVALID_REQUEST", reason, message)


def _exact_fields(obj, fields: set, where: str) -> None:
    if not isinstance(obj, dict):
        raise _invalid("wrong_type", f"{where} must be an object.")
    unknown = set(obj) - fields
    if unknown:
        raise Refusal("UNKNOWN_FIELD", "unknown_field",
                      f"{where} has unknown field(s): "
                      f"{', '.join(sorted(map(str, unknown)))}.")
    missing = fields - set(obj)
    if missing:
        raise _invalid("missing_field",
                       f"{where} is missing field(s): {', '.join(sorted(missing))}.")


def _int(value, field: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) \
            or not lo <= value <= hi:
        raise _invalid("bad_integer", f"{field} must be an integer in {lo}..{hi}.")
    return value


def validate_descriptor(record) -> dict:
    """One synthetic fixture: shape only, no content and no endpoints."""
    _exact_fields(record, {"schema", "fixture_id", "observation",
                           "piece_length", "files"}, "descriptor")
    if record["schema"] != DESCRIPTOR_SCHEMA:
        raise _invalid("wrong_schema", f"schema must be {DESCRIPTOR_SCHEMA}.")
    validate_id(record["fixture_id"], "fixture_id")
    if record["observation"] not in OBSERVATION_OUTCOMES:
        raise _invalid("bad_observation_outcome",
                       f"observation must be one of {', '.join(OBSERVATION_OUTCOMES)}.")
    _int(record["piece_length"], "piece_length", 16, 262_144)
    files = record["files"]
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FIXTURE_FILES:
        raise _invalid("bad_files",
                       f"files must be a list of 1..{MAX_FIXTURE_FILES} entries.")
    for entry in files:
        _exact_fields(entry, {"display_name", "size_bytes"}, "descriptor file")
        name = entry["display_name"]
        if not isinstance(name, str) or not 1 <= len(name) <= 128 \
                or any(ord(c) < 32 or ord(c) == 127
                       or 0xD800 <= ord(c) <= 0xDFFF for c in name):
            raise _invalid("bad_display_name",
                           "display_name is a bounded untrusted string.")
        _int(entry["size_bytes"], "size_bytes", 0, MAX_FIXTURE_TOTAL_BYTES)
    total = sum(entry["size_bytes"] for entry in files)
    if not 1 <= total <= MAX_FIXTURE_TOTAL_BYTES:
        raise _invalid("bad_files", "Fixture total bytes are out of bounds.")
    return json.loads(canonical_json(record))


def descriptor_infohash(descriptor: dict) -> str:
    """v1-shaped (40-hex SHA-1) but domain-separated from any torrent."""
    try:
        encoded = canonical_json(descriptor).encode("utf-8")
    except UnicodeEncodeError as exc:  # unvalidated caller, still no raw leak
        raise _invalid("lone_surrogate",
                       "Lone surrogates are not valid UTF-8 text.") from exc
    return hashlib.sha1(_DOMAIN + encoded).hexdigest()


def _manifest_sha256(descriptor: dict) -> str:
    return hashlib.sha256(
        b"btse-s1-synthetic-manifest/v1\0"
        + canonical_json(descriptor).encode("utf-8")).hexdigest()


def _files(descriptor: dict) -> list:
    return [{"index": index, "size_bytes": entry["size_bytes"],
             "display_name": entry["display_name"]}
            for index, entry in enumerate(descriptor["files"])]


def _geometry(descriptor: dict) -> tuple[int, int]:
    total = sum(entry["size_bytes"] for entry in descriptor["files"])
    return total, -(-total // descriptor["piece_length"])


def builtin_descriptors() -> list[dict]:
    """Small generated fixtures for the local CLI; no content exists."""
    def make(fixture_id, observation, files):
        return {"schema": DESCRIPTOR_SCHEMA, "fixture_id": fixture_id,
                "observation": observation, "piece_length": 1024,
                "files": [{"display_name": name, "size_bytes": size}
                          for name, size in files]}
    return [
        make("fixture-alpha", "metadata_verified",
             [("generated-a.bin", 1500), ("../untrusted name.txt", 500)]),
        make("fixture-empty", "empty_sample", [("generated-empty.bin", 64)]),
        make("fixture-peers", "peers_seen", [("generated-peers.bin", 64)]),
        make("fixture-timeout", "timeout_unknown",
             [("generated-timeout.bin", 64)]),
    ]


def synthetic_vantage(now, vantage_id: str = "s1-synthetic", **budget_overrides):
    """An owner-installed-shaped vantage record for local fixtures only.

    It attests to nothing real: placement, gateway, and attestation are
    labelled synthetic, and the fake/refusing engines never use a network.
    """
    budgets = {"max_probe_seconds": 60, "max_peers_contacted": 4,
               "max_concurrent_tasks": 2, "max_torrent_bytes": 1_048_576,
               "max_files": 32}
    budgets.update(budget_overrides)
    try:
        valid_from = format_timestamp(now - timedelta(hours=1))
        valid_until = format_timestamp(now + timedelta(days=7))
        checked_at = format_timestamp(now)
    except OverflowError as exc:  # e.g. CLI --now near year 9999
        raise _invalid("timestamp_out_of_range",
                       "The instant is outside the representable vantage "
                       "window.") from exc
    return {
        "schema": "btse-vantage/v1", "vantage_id": vantage_id, "epoch": 1,
        "gateway_identity": "s1-synthetic-no-gateway",
        "policy_domain": "s1-local-fixtures-only",
        "placement": {"kind": "network_namespace", "name": "s1-synthetic-none"},
        "network_families": ["ipv4"],
        "protocols": {"dht_udp": True, "peer_tcp": True, "peer_utp": False,
                      "trackers": False, "lsd": False, "upnp": False,
                      "nat_pmp": False},
        "valid_from": valid_from,
        "valid_until": valid_until,
        "budgets": budgets,
        "attestation": {"method": "s1-synthetic-fixture",
                        "checked_at": checked_at,
                        "max_age_seconds": 86_400, "ok": True},
        "authorized_by": "s1-local-operator",
        "authorization_ref": "s1-local-fixtures-only",
    }


class FakeEngine:
    """Deterministic synthetic records; clearly fake, no network, no I/O.

    ``on_execute`` is an in-process test seam (for example, recording a
    cancel while the task is RUNNING); it is not a transport surface.
    Artifact records carry ``fake-`` identifiers and no payload is written
    anywhere: the S0 verification method string is the frozen contract's,
    not a claim that any piece existed.
    """

    def __init__(self, on_execute=None):
        self._service = None
        self._on_execute = on_execute

    def bind(self, service) -> None:
        self._service = service

    def execute(self, task: dict) -> dict:
        if self._service is None:
            raise RuntimeError("fake engine is not bound to a service")
        if self._on_execute is not None:
            self._on_execute(task)
        descriptor = self._service._descriptor_for(task["infohash"],
                                                   task["principal"])
        if descriptor is None:  # admission makes this unreachable in S1
            raise RuntimeError("no synthetic descriptor for claimed task")
        budgets = self._service._vantage_budgets(task["vantage_id"])
        now = self._service._clock()
        if task["intent"] == "observe":
            return self._observation(task, descriptor, budgets, now)
        return self._artifact(task, descriptor, now)

    def _observation(self, task, descriptor, budgets, now) -> dict:
        budget = task["spec"]["budget_seconds"]
        elapsed = min(5, budget)
        outcome = descriptor["observation"]
        # Never do more work than the intent or the vantage admits: without
        # want_metadata, or with no peer-contact budget, a metadata fixture
        # reads PEERS_SEEN, exactly at the evidence actually simulated.
        if outcome == "metadata_verified" and (
                not task["spec"]["want_metadata"]
                or budgets.get("max_peers_contacted", 0) < 1):
            outcome = "peers_seen"
        total_bytes = 256
        rate = budgets.get("max_bytes_per_second")
        if rate is not None:
            total_bytes = min(total_bytes, rate * elapsed)
        record = {
            "schema": "btse-live-observation/v1",
            "observation_id": f"fake-obs-{task['task_id'][:32]}",
            "hash_algorithm": "sha1", "infohash": task["infohash"],
            "vantage_id": task["vantage_id"],
            "vantage_epoch": task["vantage_epoch"],
            "methods": ["dht_get_peers"], "engine": dict(FAKE_ENGINE),
            "source_sha": _FAKE_SOURCE_SHA,
            "request_id": f"req-{task['task_id'][:16]}",
            "principal": task["principal"],
            "started_at": format_timestamp(now),
            "finished_at": format_timestamp(now + timedelta(seconds=elapsed)),
            "expires_at": format_timestamp(now + timedelta(seconds=elapsed)),
            "clock_source": "s1-fake-clock", "budget_seconds": budget,
            "elapsed_seconds": elapsed,
            "work": {"dht_queries": 3, "peers_returned": 0,
                     "peers_contacted": 0, "bytes_in": total_bytes // 2,
                     "bytes_out": total_bytes - total_bytes // 2},
            "evidence_level": outcome.upper(),
            "peers": {"ipv4_count": 0, "ipv6_count": 0},
            "metadata": None, "reason_code": None,
        }
        if outcome in ("peers_seen", "metadata_verified"):
            record["work"]["peers_returned"] = 2
            record["peers"] = {"ipv4_count": 2, "ipv6_count": 0}
        if outcome == "metadata_verified":
            total, pieces = _geometry(descriptor)
            record["methods"] = ["dht_get_peers", "bep9_metadata"]
            record["work"]["peers_contacted"] = 1
            record["metadata"] = {
                "manifest_sha256": _manifest_sha256(descriptor),
                "total_bytes": total,
                "piece_length": descriptor["piece_length"],
                "piece_count": pieces, "file_count": len(descriptor["files"]),
                "files": _files(descriptor)}
        if outcome == "timeout_unknown":
            record["reason_code"] = "s1_fake_timeout"
        return record

    def _artifact(self, task, descriptor, now) -> dict:
        total, pieces = _geometry(descriptor)
        return {
            "schema": "btse-staged-artifact/v1",
            "artifact_id": f"fake-artifact-{task['task_id'][:32]}",
            "infohash": task["infohash"],
            "manifest_sha256": _manifest_sha256(descriptor),
            "files": [{**entry,
                       "sha256": hashlib.sha256(
                           f"btse-s1-fake-file\0{task['infohash']}\0"
                           f"{entry['index']}".encode()).hexdigest(),
                       "stored_name": f"{entry['index']:06d}"}
                      for entry in _files(descriptor)],
            "total_verified_bytes": total,
            "vantage_id": task["vantage_id"],
            "vantage_epoch": task["vantage_epoch"],
            "observation_id": task["spec"]["observation_id"],
            "task_id": task["task_id"],
            "started_at": format_timestamp(now),
            "finished_at": format_timestamp(now + timedelta(seconds=5)),
            "verification": {"method": "sha1_pieces+sha256_files",
                             "piece_count": pieces, "pieces_verified": pieces},
            "landing_id": f"fake-landing-{task['task_id'][:16]}",
            "retention_class": "staged_until_consumer_ack",
            "consumer_ack": None,
        }
