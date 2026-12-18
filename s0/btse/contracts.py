"""Frozen S0 contract validation for BTSE.

Pure standard-library logic.  This module opens no sockets, reads no files,
and performs no network or engine work.  The JSON Schema files in
``../schemas/`` are the wire contract; the validators here enforce that
contract plus the semantic rules JSON Schema cannot express (sums,
cross-field evidence rules, index sequences).

Boundaries implemented here (ADR-001, as carried by the thinnest-slice
design):

* a vantage is owner-installed and never request-supplied -- request shapes
  have no route/interface/proxy/tracker/credential fields, and unknown
  fields are refused;
* probe (``observe``) and acquisition (``acquire``) are separate intents;
* an observation carries exactly one evidence level and evidence is never
  inferred upward;
* peer data is counts only -- there is no field in which an endpoint could
  be placed;
* staged files are named by index; torrent-supplied names survive only as
  untrusted display strings.
"""

from __future__ import annotations

import base64
import json
import re
from datetime import datetime, timezone
from urllib.parse import parse_qsl

EVIDENCE_LEVELS = (
    "POLICY_BLOCKED",
    "TIMEOUT_UNKNOWN",
    "EMPTY_SAMPLE",
    "PEERS_SEEN",
    "METADATA_VERIFIED",
)
TASK_STATES = ("QUEUED", "RUNNING", "VERIFIED", "CANCELLED", "UNKNOWN")
TERMINAL_STATES = ("VERIFIED", "CANCELLED", "UNKNOWN")
INTENTS = ("observe", "acquire")
SCOPES = ("observe", "acquire", "read", "cancel")

MAX_REQUEST_BYTES = 16_384
MAX_RECORD_BYTES = 4_194_304
MAX_MAGNET_CHARS = 2_048

# Timestamps are recorded to the second while elapsed_seconds may be
# fractional, and an engine needs a little teardown room past its budget.
# These are the only tolerances: beyond them a record's times disagree with
# each other or with the budget it was given (B1).
_ELAPSED_TOLERANCE_SECONDS = 2
_BUDGET_SLACK_SECONDS = 5

# Stable refusal codes.  A code never changes meaning; ``reason`` on a
# Refusal narrows the cause without inventing a new top-level code.
REFUSAL_CODES = {
    "INVALID_REQUEST": "The request or record is malformed or semantically invalid.",
    "UNKNOWN_FIELD": "A field outside the frozen schema was supplied; nothing is ignored.",
    "REQUEST_TOO_LARGE": "The encoded request or record exceeds its size bound.",
    "INVALID_INFOHASH": "The infohash is not a BitTorrent v1 40-hex SHA-1 value.",
    "INVALID_MAGNET": "The magnet URI has no usable v1 btih; hints are never followed.",
    "SCOPE_DENIED": "The principal does not hold the scope this operation requires.",
    "POLICY_BLOCKED": "No admitted vantage permits this work now (absent, expired, "
    "epoch mismatch, stale/failed attestation, or protocol not admitted). "
    "Nothing was contacted and no fallback was attempted.",
    "CONFLICT": "The idempotency key already names a different specification.",
    "CAPACITY_EXCEEDED": "Active (QUEUED+RUNNING) capacity or vantage concurrency "
    "is full. Terminal tombstones never count against this.",
    "NOT_FOUND": "No task or record exists under that identifier.",
    "TASK_TERMINAL": "The task is already VERIFIED, CANCELLED, or UNKNOWN.",
    "INVALID_TRANSITION": "The requested state transition is not permitted from "
    "the current state (including any automatic retry of UNKNOWN).",
    "ENGINE_NOT_AVAILABLE": "No engine is admitted in this slice; the kernel "
    "trusts this only from the S0 refusing engine, before any side effect, "
    "so the task remains QUEUED.",
    "OBSERVATION_NOT_VERIFIED": "Acquisition named an observation that is absent, "
    "not METADATA_VERIFIED, stale, or for a different infohash/vantage/epoch.",
    "MANIFEST_POLICY_EXCEEDED": "A verified manifest exceeds the vantage byte or "
    "file budget. Refused at admission, before payload work, when a basis "
    "observation supplies the manifest; the acknowledge-metadata-fetch path "
    "has no recorded metadata checkpoint in S0, so its kernel check at "
    "completion is post hoc and S4 must add that checkpoint before transfer.",
}


class Refusal(Exception):
    """A fail-closed refusal with a stable code and a narrowing reason."""

    def __init__(self, code: str, reason: str, message: str = "") -> None:
        if code not in REFUSAL_CODES:
            raise ValueError(f"unstable refusal code: {code!r}")
        self.code = code
        self.reason = reason
        self.message = message or REFUSAL_CODES[code]
        super().__init__(f"{code}: {reason}: {self.message}")

    def as_dict(self) -> dict:
        return {"code": self.code, "reason": self.reason, "message": self.message}


def _invalid(reason: str, message: str = "") -> Refusal:
    return Refusal("INVALID_REQUEST", reason, message)


_INFOHASH = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SOURCE_SHA = re.compile(r"^[0-9a-f]{7,64}$")
_REASON = re.compile(r"^[a-z0-9_]{1,64}$")


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def check_size(value, limit: int) -> None:
    try:
        size = len(canonical_json(value).encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise _invalid("not_json", "Value is not JSON-encodable.") from exc
    if size > limit:
        raise Refusal("REQUEST_TOO_LARGE", "encoded_size",
                      f"Encoded size {size} exceeds bound {limit}.")


def parse_timestamp(value, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise _invalid("bad_timestamp", f"{field} must be a UTC timestamp ending in Z.")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise _invalid("bad_timestamp", f"{field} is not a valid timestamp.") from exc
    if parsed.tzinfo is None:
        raise _invalid("bad_timestamp", f"{field} must carry a timezone.")
    return parsed.astimezone(timezone.utc)


def format_timestamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dict(value, field: str) -> dict:
    if not isinstance(value, dict):
        raise _invalid("wrong_type", f"{field} must be an object.")
    return value


def _fields(obj: dict, required: set, optional: set = frozenset(), where: str = "record") -> None:
    unknown = set(obj) - required - set(optional)
    if unknown:
        raise Refusal("UNKNOWN_FIELD", "unknown_field",
                      f"{where} has unknown field(s): {', '.join(sorted(map(str, unknown)))}.")
    missing = required - set(obj)
    if missing:
        raise _invalid("missing_field",
                       f"{where} is missing field(s): {', '.join(sorted(missing))}.")


def _str(value, field: str, lo: int = 1, hi: int = 128) -> str:
    if not isinstance(value, str) or not lo <= len(value) <= hi:
        raise _invalid("bad_string", f"{field} must be a string of {lo}..{hi} characters.")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise _invalid("control_characters", f"{field} contains control characters.")
    return value


def _id(value, field: str) -> str:
    if not isinstance(value, str) or not _ID.match(value):
        raise _invalid("bad_id", f"{field} is not a bounded identifier.")
    return value


validate_id = _id


def _int(value, field: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise _invalid("bad_integer", f"{field} must be an integer in {lo}..{hi}.")
    return value


def _bool(value, field: str) -> bool:
    if not isinstance(value, bool):
        raise _invalid("wrong_type", f"{field} must be a boolean.")
    return value


def validate_infohash(value) -> str:
    if not isinstance(value, str) or not _INFOHASH.match(value):
        raise Refusal("INVALID_INFOHASH", "not_v1_40_hex")
    return value.lower()


def parse_magnet(value) -> tuple[str, list[str]]:
    """Reduce a magnet URI to its v1 infohash.

    Syntax only: tracker/peer/display hints are discarded and *reported by
    parameter name* (never by value, and never followed).
    """
    if not isinstance(value, str) or len(value) > MAX_MAGNET_CHARS \
            or not value.startswith("magnet:?"):
        raise Refusal("INVALID_MAGNET", "not_a_bounded_magnet_uri")
    pairs = parse_qsl(value[len("magnet:?"):], keep_blank_values=True)
    hashes, discarded = [], []
    for name, val in pairs:
        if name == "xt" and val.lower().startswith("urn:btih:"):
            hashes.append(val[len("urn:btih:"):])
        elif name not in discarded:
            discarded.append(name)
    if len(hashes) != 1:
        raise Refusal("INVALID_MAGNET", "btih_missing_or_ambiguous")
    raw = hashes[0]
    if _INFOHASH.match(raw):
        return raw.lower(), sorted(discarded)
    if re.fullmatch(r"[A-Za-z2-7]{32}", raw):  # base32 form of the same SHA-1
        try:
            return base64.b32decode(raw.upper()).hex(), sorted(discarded)
        except ValueError as exc:
            raise Refusal("INVALID_MAGNET", "bad_base32_btih") from exc
    raise Refusal("INVALID_MAGNET", "unsupported_btih")


def _display_name(value) -> str:
    # Untrusted display string only: length-capped, no control characters.
    # Slashes or ".." may appear; they are never used as a filesystem path.
    return _str(value, "display_name", 1, 512)


def _files(value, *, artifact: bool) -> list:
    if not isinstance(value, list) or not 1 <= len(value) <= 100_000:
        raise _invalid("bad_files", "files must be a list of 1..100000 entries.")
    required = {"index", "size_bytes", "display_name"}
    if artifact:
        required |= {"sha256", "stored_name"}
    for position, entry in enumerate(value):
        _dict(entry, "file")
        _fields(entry, required, where="file")
        if _int(entry["index"], "index", 0, 999_999) != position:
            raise _invalid("file_index_sequence",
                           "File indexes must be 0..n-1 in order, without gaps.")
        _int(entry["size_bytes"], "size_bytes", 0, 2**63 - 1)
        _display_name(entry["display_name"])
        if artifact:
            if not isinstance(entry["sha256"], str) or not _SHA256.match(entry["sha256"]):
                raise _invalid("bad_sha256", "file sha256 must be 64 lowercase hex.")
            if entry["stored_name"] != f"{position:06d}":
                raise _invalid("stored_name_not_index",
                               "Stored files are named by index, never by torrent name.")
    return value


# --------------------------------------------------------------------------
# btse-vantage/v1 -- owner-installed, never request-supplied
# --------------------------------------------------------------------------

def validate_vantage(record) -> dict:
    _dict(record, "vantage")
    check_size(record, MAX_REQUEST_BYTES)
    _fields(record, {
        "schema", "vantage_id", "epoch", "gateway_identity", "policy_domain",
        "placement", "network_families", "protocols", "valid_from", "valid_until",
        "budgets", "attestation", "authorized_by", "authorization_ref",
    }, where="vantage")
    if record["schema"] != "btse-vantage/v1":
        raise _invalid("wrong_schema", "schema must be btse-vantage/v1.")
    _id(record["vantage_id"], "vantage_id")
    _int(record["epoch"], "epoch", 1, 2**31 - 1)
    _str(record["gateway_identity"], "gateway_identity")
    _str(record["policy_domain"], "policy_domain")
    _str(record["authorized_by"], "authorized_by")
    _str(record["authorization_ref"], "authorization_ref", 1, 512)

    placement = _dict(record["placement"], "placement")
    _fields(placement, {"kind", "name"}, where="placement")
    if placement["kind"] not in ("network_namespace", "interface", "container_network"):
        raise _invalid("bad_placement", "placement.kind is not an admitted enforcement point.")
    _str(placement["name"], "placement.name")

    families = record["network_families"]
    if not isinstance(families, list) or not families \
            or len(set(families)) != len(families) \
            or any(f not in ("ipv4", "ipv6") for f in families):
        raise _invalid("bad_network_families", "network_families must be a unique subset of ipv4/ipv6.")

    protocols = _dict(record["protocols"], "protocols")
    _fields(protocols, {"dht_udp", "peer_tcp", "peer_utp", "trackers", "lsd",
                        "upnp", "nat_pmp"}, where="protocols")
    for name, value in protocols.items():
        _bool(value, f"protocols.{name}")
    # This slice is DHT-only with no local discovery or port mapping.  These
    # are frozen off, not merely defaulted off.
    for name in ("trackers", "lsd", "upnp", "nat_pmp"):
        if protocols[name]:
            raise _invalid("protocol_not_in_slice", f"protocols.{name} must be false in this slice.")

    if parse_timestamp(record["valid_until"], "valid_until") <= \
            parse_timestamp(record["valid_from"], "valid_from"):
        raise _invalid("bad_validity", "valid_until must be after valid_from.")

    budgets = _dict(record["budgets"], "budgets")
    _fields(budgets, {"max_probe_seconds", "max_peers_contacted",
                      "max_concurrent_tasks", "max_torrent_bytes", "max_files"},
            {"max_bytes_per_second"}, where="budgets")
    _int(budgets["max_probe_seconds"], "max_probe_seconds", 1, 3600)
    _int(budgets["max_peers_contacted"], "max_peers_contacted", 0, 10_000)
    _int(budgets["max_concurrent_tasks"], "max_concurrent_tasks", 1, 64)
    _int(budgets["max_torrent_bytes"], "max_torrent_bytes", 1, 2**63 - 1)
    _int(budgets["max_files"], "max_files", 1, 100_000)
    if "max_bytes_per_second" in budgets:
        _int(budgets["max_bytes_per_second"], "max_bytes_per_second", 1, 2**63 - 1)

    attestation = _dict(record["attestation"], "attestation")
    _fields(attestation, {"method", "checked_at", "max_age_seconds", "ok"},
            where="attestation")
    _str(attestation["method"], "attestation.method")
    parse_timestamp(attestation["checked_at"], "attestation.checked_at")
    _int(attestation["max_age_seconds"], "max_age_seconds", 1, 86_400)
    _bool(attestation["ok"], "attestation.ok")
    return json.loads(canonical_json(record))


# --------------------------------------------------------------------------
# Requests (task schema $defs) -- separate observe / acquire intents
# --------------------------------------------------------------------------

def _request_subject(request: dict) -> tuple[str, list[str]]:
    has_hash, has_magnet = "infohash" in request, "magnet" in request
    if has_hash == has_magnet:
        raise _invalid("subject_ambiguous",
                       "Supply exactly one of infohash or magnet.")
    if has_hash:
        return validate_infohash(request["infohash"]), []
    return parse_magnet(request["magnet"])


def validate_request(request) -> tuple[dict, list[str]]:
    """Return (normalised request, discarded magnet hint names).

    Normalisation reduces a magnet to its infohash and fills defaults, so
    idempotency comparison is over meaning, not spelling.  No vantage
    policy is applied here; that is the kernel's preflight.
    """
    _dict(request, "request")
    check_size(request, MAX_REQUEST_BYTES)
    schema = request.get("schema")
    if schema == "btse-observe-request/v1":
        _fields(request, {"schema", "budget_seconds", "idempotency_key"},
                {"infohash", "magnet", "vantage_id", "want_metadata"},
                where="observe request")
        infohash, discarded = _request_subject(request)
        normalised = {
            "intent": "observe",
            "infohash": infohash,
            "vantage_id": _id(request["vantage_id"], "vantage_id")
            if "vantage_id" in request else None,
            "idempotency_key": _str(request["idempotency_key"], "idempotency_key", 1, 200),
            "budget_seconds": _int(request["budget_seconds"], "budget_seconds", 1, 3600),
            "want_metadata": _bool(request.get("want_metadata", False), "want_metadata"),
        }
    elif schema == "btse-acquire-request/v1":
        _fields(request, {"schema", "idempotency_key"},
                {"infohash", "magnet", "vantage_id", "observation_id",
                 "acknowledge_metadata_fetch", "expected_manifest_sha256"},
                where="acquire request")
        infohash, discarded = _request_subject(request)
        observation_id = request.get("observation_id")
        expected = request.get("expected_manifest_sha256")
        if expected is not None and not (isinstance(expected, str) and _SHA256.match(expected)):
            raise _invalid("bad_sha256", "expected_manifest_sha256 must be 64 lowercase hex.")
        normalised = {
            "intent": "acquire",
            "infohash": infohash,
            "vantage_id": _id(request["vantage_id"], "vantage_id")
            if "vantage_id" in request else None,
            "idempotency_key": _str(request["idempotency_key"], "idempotency_key", 1, 200),
            "observation_id": _id(observation_id, "observation_id")
            if observation_id is not None else None,
            "acknowledge_metadata_fetch": _bool(
                request.get("acknowledge_metadata_fetch", False),
                "acknowledge_metadata_fetch"),
            "expected_manifest_sha256": expected,
        }
        if normalised["observation_id"] is None and not normalised["acknowledge_metadata_fetch"]:
            raise _invalid("metadata_basis_missing",
                           "Acquisition needs a METADATA_VERIFIED observation_id or an "
                           "explicit acknowledgement that metadata is fetched and "
                           "policy-checked first.")
    else:
        raise _invalid("wrong_schema",
                       "schema must be btse-observe-request/v1 or btse-acquire-request/v1.")
    return normalised, discarded


# --------------------------------------------------------------------------
# btse-live-observation/v1
# --------------------------------------------------------------------------

def validate_observation(record) -> dict:
    _dict(record, "observation")
    check_size(record, MAX_RECORD_BYTES)
    _fields(record, {
        "schema", "observation_id", "hash_algorithm", "infohash", "vantage_id",
        "vantage_epoch", "methods", "engine", "source_sha", "request_id",
        "principal", "started_at", "finished_at", "expires_at", "clock_source",
        "budget_seconds", "elapsed_seconds", "work", "evidence_level", "peers",
        "metadata", "reason_code",
    }, where="observation")
    if record["schema"] != "btse-live-observation/v1":
        raise _invalid("wrong_schema", "schema must be btse-live-observation/v1.")
    _id(record["observation_id"], "observation_id")
    if record["hash_algorithm"] != "sha1":
        raise _invalid("bad_hash_algorithm", "This slice is BitTorrent v1 (sha1) only.")
    if validate_infohash(record["infohash"]) != record["infohash"]:
        raise _invalid("infohash_not_normalised", "Recorded infohashes are lowercase.")
    _id(record["vantage_id"], "vantage_id")
    _int(record["vantage_epoch"], "vantage_epoch", 1, 2**31 - 1)
    methods = record["methods"]
    if not isinstance(methods, list) or len(set(methods)) != len(methods) \
            or any(m not in ("dht_get_peers", "bep9_metadata") for m in methods):
        raise _invalid("bad_methods", "methods must be a unique subset of dht_get_peers/bep9_metadata.")
    engine = _dict(record["engine"], "engine")
    _fields(engine, {"name", "version"}, where="engine")
    _str(engine["name"], "engine.name")
    _str(engine["version"], "engine.version")
    if not isinstance(record["source_sha"], str) or not _SOURCE_SHA.match(record["source_sha"]):
        raise _invalid("bad_source_sha", "source_sha must be 7..64 lowercase hex.")
    _id(record["request_id"], "request_id")
    _id(record["principal"], "principal")
    _str(record["clock_source"], "clock_source")
    started = parse_timestamp(record["started_at"], "started_at")
    finished = parse_timestamp(record["finished_at"], "finished_at")
    expires = parse_timestamp(record["expires_at"], "expires_at")
    if finished < started or expires < finished:
        raise _invalid("bad_times", "Require started_at <= finished_at <= expires_at.")
    _int(record["budget_seconds"], "budget_seconds", 1, 3600)
    elapsed = record["elapsed_seconds"]
    if isinstance(elapsed, bool) or not isinstance(elapsed, (int, float)) \
            or not 0 <= elapsed <= 86_400:
        raise _invalid("bad_elapsed", "elapsed_seconds must be a number in 0..86400.")
    duration = (finished - started).total_seconds()
    if abs(elapsed - duration) > _ELAPSED_TOLERANCE_SECONDS:
        raise _invalid("times_disagree",
                       "elapsed_seconds must agree with finished_at - started_at.")
    if max(elapsed, duration) > record["budget_seconds"] + _BUDGET_SLACK_SECONDS:
        raise _invalid("budget_exceeded",
                       "The probe ran past its budget_seconds (plus teardown slack).")
    if record["reason_code"] is not None and not (
            isinstance(record["reason_code"], str) and _REASON.match(record["reason_code"])):
        raise _invalid("bad_reason_code", "reason_code must be null or a stable snake_case code.")

    work = _dict(record["work"], "work")
    _fields(work, {"dht_queries", "peers_returned", "peers_contacted",
                   "bytes_in", "bytes_out"}, where="work")
    for name in work:
        _int(work[name], f"work.{name}", 0, 2**63 - 1)
    peers = _dict(record["peers"], "peers")
    _fields(peers, {"ipv4_count", "ipv6_count"}, where="peers")  # counts only
    _int(peers["ipv4_count"], "ipv4_count", 0, 10_000_000)
    _int(peers["ipv6_count"], "ipv6_count", 0, 10_000_000)
    if peers["ipv4_count"] + peers["ipv6_count"] != work["peers_returned"]:
        raise _invalid("peer_counts_disagree",
                       "Peer family counts must sum to work.peers_returned.")

    level = record["evidence_level"]
    if level not in EVIDENCE_LEVELS:
        raise _invalid("bad_evidence_level",
                       f"evidence_level must be one of {', '.join(EVIDENCE_LEVELS)}.")
    metadata = record["metadata"]
    # Evidence is never inferred upward: each level must carry exactly the
    # work that earns it, and no more (B2).  Discovery in this slice is
    # DHT-only with no retained endpoints, so BEP9 is reachable only through
    # peers this same probe returned, and contacting a peer is BEP9 work.
    if work["peers_contacted"] > work["peers_returned"]:
        raise _invalid("evidence_overclaimed",
                       "peers_contacted cannot exceed peers_returned.")
    if level == "POLICY_BLOCKED":
        if methods or any(work.values()) or metadata is not None:
            raise _invalid("evidence_overclaimed",
                           "POLICY_BLOCKED means no method ran and no work was done.")
    elif level == "TIMEOUT_UNKNOWN":
        if "dht_get_peers" not in methods or work["dht_queries"] < 1 \
                or metadata is not None \
                or ("bep9_metadata" in methods) != (work["peers_contacted"] >= 1):
            raise _invalid("evidence_overclaimed",
                           "TIMEOUT_UNKNOWN requires DHT work that actually ran, "
                           "no metadata, and BEP9 exactly when a peer was contacted.")
    elif level == "EMPTY_SAMPLE":
        if set(methods) != {"dht_get_peers"} or work["dht_queries"] < 1 \
                or work["peers_returned"] != 0 or work["peers_contacted"] != 0 \
                or metadata is not None:
            raise _invalid("evidence_overclaimed",
                           "EMPTY_SAMPLE requires an answered DHT sample with no peers; "
                           "it is not global absence.")
    elif level == "PEERS_SEEN":
        if set(methods) != {"dht_get_peers"} or work["dht_queries"] < 1 \
                or work["peers_returned"] < 1 or work["peers_contacted"] != 0 \
                or metadata is not None:
            raise _invalid("evidence_overclaimed",
                           "PEERS_SEEN requires DHT-returned peers, none contacted, "
                           "no metadata.")
    elif level == "METADATA_VERIFIED":
        if set(methods) != {"dht_get_peers", "bep9_metadata"} \
                or work["dht_queries"] < 1 or work["peers_returned"] < 1 \
                or work["peers_contacted"] < 1 or metadata is None:
            raise _invalid("evidence_overclaimed",
                           "METADATA_VERIFIED requires DHT peers and BEP9 metadata "
                           "whose SHA-1 matched.")

    if metadata is not None:
        _dict(metadata, "metadata")
        _fields(metadata, {"manifest_sha256", "total_bytes", "piece_length",
                           "piece_count", "file_count", "files"}, where="metadata")
        if not isinstance(metadata["manifest_sha256"], str) \
                or not _SHA256.match(metadata["manifest_sha256"]):
            raise _invalid("bad_sha256", "manifest_sha256 must be 64 lowercase hex.")
        files = _files(metadata["files"], artifact=False)
        _int(metadata["total_bytes"], "total_bytes", 1, 2**63 - 1)
        _int(metadata["piece_length"], "piece_length", 1, 2**31 - 1)
        _int(metadata["piece_count"], "piece_count", 1, 2**31 - 1)
        if metadata["file_count"] != len(files) \
                or metadata["total_bytes"] != sum(f["size_bytes"] for f in files):
            raise _invalid("manifest_disagrees",
                           "file_count and total_bytes must agree with files.")
        expected_pieces = -(-metadata["total_bytes"] // metadata["piece_length"])
        if metadata["piece_count"] != expected_pieces:
            raise _invalid("manifest_disagrees", "piece_count must agree with geometry.")
    return json.loads(canonical_json(record))


def observation_freshness(record: dict, now: datetime) -> str:
    """CURRENT until expires_at, then STALE.  Computed on read, never stored,
    so history can never silently present itself as fresh."""
    return "STALE" if now >= parse_timestamp(record["expires_at"], "expires_at") else "CURRENT"


# --------------------------------------------------------------------------
# btse-staged-artifact/v1
# --------------------------------------------------------------------------

def validate_artifact(record) -> dict:
    _dict(record, "artifact")
    check_size(record, MAX_RECORD_BYTES)
    _fields(record, {
        "schema", "artifact_id", "infohash", "manifest_sha256", "files",
        "total_verified_bytes", "vantage_id", "vantage_epoch", "observation_id",
        "task_id", "started_at", "finished_at", "verification", "landing_id",
        "retention_class", "consumer_ack",
    }, where="artifact")
    if record["schema"] != "btse-staged-artifact/v1":
        raise _invalid("wrong_schema", "schema must be btse-staged-artifact/v1.")
    _id(record["artifact_id"], "artifact_id")
    if validate_infohash(record["infohash"]) != record["infohash"]:
        raise _invalid("infohash_not_normalised", "Recorded infohashes are lowercase.")
    if not isinstance(record["manifest_sha256"], str) \
            or not _SHA256.match(record["manifest_sha256"]):
        raise _invalid("bad_sha256", "manifest_sha256 must be 64 lowercase hex.")
    files = _files(record["files"], artifact=True)
    _int(record["total_verified_bytes"], "total_verified_bytes", 1, 2**63 - 1)
    if record["total_verified_bytes"] != sum(f["size_bytes"] for f in files):
        raise _invalid("artifact_disagrees",
                       "total_verified_bytes must equal the sum of file sizes.")
    _id(record["vantage_id"], "vantage_id")
    _int(record["vantage_epoch"], "vantage_epoch", 1, 2**31 - 1)
    if record["observation_id"] is not None:
        _id(record["observation_id"], "observation_id")
    if not isinstance(record["task_id"], str) or not _SHA256.match(record["task_id"]):
        raise _invalid("bad_task_id", "task_id is the content-addressed SHA-256 identity.")
    if parse_timestamp(record["finished_at"], "finished_at") < \
            parse_timestamp(record["started_at"], "started_at"):
        raise _invalid("bad_times", "finished_at must not precede started_at.")
    verification = _dict(record["verification"], "verification")
    _fields(verification, {"method", "piece_count", "pieces_verified"},
            where="verification")
    if verification["method"] != "sha1_pieces+sha256_files":
        raise _invalid("bad_verification",
                       "Verification is BTSE's own piece SHA-1 + file SHA-256 readback.")
    _int(verification["piece_count"], "piece_count", 1, 2**31 - 1)
    if verification["pieces_verified"] != verification["piece_count"]:
        raise _invalid("not_fully_verified",
                       "A staged artifact exists only when every piece verified.")
    # A logical landing identifier, never an unrestricted host path.
    _id(record["landing_id"], "landing_id")
    if record["retention_class"] != "staged_until_consumer_ack":
        raise _invalid("bad_retention_class",
                       "retention_class must be staged_until_consumer_ack in this slice.")
    ack = record["consumer_ack"]
    if ack is not None:
        _dict(ack, "consumer_ack")
        _fields(ack, {"consumer", "acknowledged_at", "reference"}, where="consumer_ack")
        _id(ack["consumer"], "consumer_ack.consumer")
        parse_timestamp(ack["acknowledged_at"], "consumer_ack.acknowledged_at")
        _str(ack["reference"], "consumer_ack.reference", 1, 512)
    return json.loads(canonical_json(record))
