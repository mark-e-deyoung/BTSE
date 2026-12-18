"""BTSE S0 kernel: one process, standard library only, SQLite in WAL mode.

No sockets are opened anywhere in this module, no engine is admitted, and no
credentials are issued.  Scopes are a kernel interface (a caller presents a
``Principal``); turning that into short-lived local token files is S1 work,
and real HLIB integration is externally owned and NOT_RUN.

Structural decisions carried from the independent review:

* F4 (lifetime caps): only QUEUED+RUNNING tasks consume active capacity.
  Terminal tasks are tombstones, retained for idempotency and history, with
  no lifetime enrollment limit.  Deleting a tombstone is an explicit,
  acknowledged, audited operator act.
* F5 (crash bricking): admission is one SQLite transaction (intent, spec,
  and audit commit together or not at all).  On start, every row is checked
  independently: valid QUEUED work resumes, RUNNING work becomes UNKNOWN
  (never auto-retried), and a torn/invalid row is quarantined by rowid.
  That covers torn rows, not a corrupt database file or disk failure.
* F10 (busy-window cancel): dispatch is a recorded sub-state of QUEUED, and
  a cancel arriving inside that window records durable intent instead of
  being refused and lost.
* F3/F7 (scopes, diagnostics): observe/acquire/read/cancel are separate
  scopes, and admissions, refusals, cancels, transitions, and recovery are
  audit events carrying principal, scope, and request ID.  Infohashes are
  deliberately not written to the audit table.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .contracts import (
    INTENTS,
    MAX_RECORD_BYTES,
    MAX_REQUEST_BYTES,
    SCOPES,
    TASK_STATES,
    TERMINAL_STATES,
    Refusal,
    canonical_json,
    format_timestamp,
    observation_freshness,
    parse_timestamp,
    validate_artifact,
    validate_id,
    validate_infohash,
    validate_observation,
    validate_request,
    validate_vantage,
)

# Observation expiry is set by kernel policy, never by the engine that
# produced the record (B1): the kernel stamps finished_at + this TTL over
# whatever expires_at arrived.  Short by design; history is labelled STALE.
DEFAULT_OBSERVATION_TTL_SECONDS = 600
# Engine and kernel clocks may differ a little; beyond this a record is
# future-dated or predates the task it claims to answer.
_CLOCK_SKEW_SECONDS = 60
# Teardown room past a probe budget, mirroring the contract validator's
# budget slack.  A claimed probe must finish inside claim + budget + this
# slack + clock skew (N1): claim is the start of the execution window.
_TEARDOWN_SLACK_SECONDS = 5
# Kernel-supported event/config timestamps (H3).  The wire validators parse
# any ISO year, but skew/budget/TTL arithmetic on year 1 or 9999 overflows
# ``datetime``; a torn row or vantage outside this range is refused or
# quarantined instead of bricking start or completion.  A stored
# observation's ``expires_at`` is not range-checked on its own: it is bound
# to 1..3600s after a bounded ``finished_at``, so kernel-stamped expiry at
# the upper edge stays readable.
_TIMESTAMP_MIN = datetime(1970, 1, 1, tzinfo=timezone.utc)
_TIMESTAMP_MAX = datetime(2100, 1, 1, tzinfo=timezone.utc)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT NOT NULL PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    intent TEXT NOT NULL,
    infohash TEXT NOT NULL,
    vantage_id TEXT NOT NULL,
    vantage_epoch INTEGER NOT NULL,
    principal TEXT NOT NULL,
    state TEXT NOT NULL,
    cancel_intent INTEGER NOT NULL DEFAULT 0,
    dispatching INTEGER NOT NULL DEFAULT 0,
    request_json TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    spec_sha256 TEXT NOT NULL,
    result_json TEXT,
    result_id TEXT,
    cause TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    terminal_at TEXT,
    claimed_at TEXT
);
-- The unique result_id index (H1) is created after recovery, so a legacy
-- database holding duplicates is quarantined row by row instead of
-- failing to start.
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    principal TEXT NOT NULL,
    scope TEXT,
    request_id TEXT NOT NULL,
    action TEXT NOT NULL,
    task_id TEXT,
    outcome TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS quarantine (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    reason TEXT NOT NULL,
    raw TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class Principal:
    """An authenticated caller as presented to the kernel.

    S0 issues no credentials: constructing a Principal is the caller's side
    of the interface, and S1 must bind it to a real local credential before
    any transport exists.
    """

    principal_id: str
    scopes: frozenset = field(default_factory=frozenset)

    def __post_init__(self):
        validate_id(self.principal_id, "principal")
        object.__setattr__(self, "scopes", frozenset(self.scopes))
        unknown = self.scopes - set(SCOPES)
        if unknown:
            raise Refusal("INVALID_REQUEST", "unknown_scope",
                          f"Unknown scope(s): {', '.join(sorted(unknown))}.")


class RefusingEngine:
    """The only engine admitted in S0.  It refuses before any side effect."""

    def execute(self, task: dict) -> dict:
        raise Refusal(
            "ENGINE_NOT_AVAILABLE", "no_engine_in_s0",
            "S0 has contracts and a kernel only; engine work is the S2 spike "
            "and later slices. The task remains QUEUED.")


def task_identity(intent: str, infohash: str, vantage_id: str,
                  idempotency_key: str) -> str:
    """Content-addressed task identity (never job-NNNN)."""
    envelope = {"intent": intent, "infohash": infohash,
                "vantage_id": vantage_id, "idempotency_key": idempotency_key}
    return hashlib.sha256(canonical_json(envelope).encode("utf-8")).hexdigest()


def _bounded_timestamp(value, field: str) -> datetime:
    parsed = parse_timestamp(value, field)
    if not _TIMESTAMP_MIN <= parsed <= _TIMESTAMP_MAX:
        raise Refusal("INVALID_REQUEST", "timestamp_out_of_range",
                      f"{field} is outside the kernel-supported range "
                      "1970-01-01T00:00:00Z..2100-01-01T00:00:00Z.")
    return parsed


def _spec_digest(task_id: str, vantage_epoch: int, request: dict, spec: dict) -> str:
    envelope = {"task_id": task_id, "vantage_epoch": vantage_epoch,
                "request": request, "spec": spec}
    return hashlib.sha256(canonical_json(envelope).encode("utf-8")).hexdigest()


class Kernel:
    def __init__(self, db_path, vantages=(), clock=None, engine=None,
                 max_active_tasks: int = 32,
                 observation_ttl_seconds: int = DEFAULT_OBSERVATION_TTL_SECONDS):
        if isinstance(max_active_tasks, bool) or not isinstance(max_active_tasks, int) \
                or max_active_tasks < 1:
            raise Refusal("INVALID_REQUEST", "bad_capacity",
                          "max_active_tasks must be a positive integer.")
        if isinstance(observation_ttl_seconds, bool) \
                or not isinstance(observation_ttl_seconds, int) \
                or not 1 <= observation_ttl_seconds <= 3600:
            raise Refusal("INVALID_REQUEST", "bad_observation_ttl",
                          "observation_ttl_seconds must be an integer in 1..3600; "
                          "expiry is short kernel policy, not engine assertion.")
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._engine = engine or RefusingEngine()
        self._max_active = max_active_tasks
        self._observation_ttl = observation_ttl_seconds
        self._lock = threading.RLock()
        # Vantages are owner-installed configuration handed to the kernel at
        # construction.  No request path can add or alter one.
        self._vantages = {}
        for record in vantages:
            vantage = validate_vantage(record)
            # A year-9999 validity edge must fail at install, not overflow
            # the skew arithmetic at completion (H3).
            _bounded_timestamp(vantage["valid_from"], "valid_from")
            _bounded_timestamp(vantage["valid_until"], "valid_until")
            _bounded_timestamp(vantage["attestation"]["checked_at"],
                               "attestation.checked_at")
            if vantage["vantage_id"] in self._vantages:
                raise Refusal("INVALID_REQUEST", "duplicate_vantage",
                              f"Vantage {vantage['vantage_id']} installed twice.")
            self._vantages[vantage["vantage_id"]] = vantage

        path = Path(db_path)
        if str(path) != ":memory:":
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(path.parent, 0o700)
            except OSError:
                pass
        self._db = sqlite3.connect(str(path), isolation_level=None,
                                   check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(_SCHEMA)
        if str(path) != ":memory:" and path.exists():
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        with self._lock:
            self._migrate()
            self._recover()
            # H1 backstop: result IDs are unique in the store, not merely
            # checked at completion.  Recovery above has already
            # quarantined any legacy duplicates, so this cannot brick start.
            self._db.execute("DROP INDEX IF EXISTS tasks_result_id")
            self._db.execute(
                "CREATE UNIQUE INDEX tasks_result_id ON tasks(result_id)"
                " WHERE result_id IS NOT NULL")

    def _migrate(self) -> None:
        columns = {row["name"] for row in
                   self._db.execute("PRAGMA table_info(tasks)")}
        if "claimed_at" not in columns:
            self._db.execute("ALTER TABLE tasks ADD COLUMN claimed_at TEXT")
            # The audit table recorded every claim; backfill from it rather
            # than inventing a time.  QUEUED work has no live claim.
            self._db.execute(
                "UPDATE tasks SET claimed_at = (SELECT MAX(at) FROM audit"
                " WHERE audit.task_id = tasks.task_id"
                " AND audit.action = 'finish_dispatch'"
                " AND audit.outcome = 'RUNNING')"
                " WHERE state != 'QUEUED'")

    # -- plumbing ----------------------------------------------------------

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _now(self) -> datetime:
        return self._clock().astimezone(timezone.utc)

    @contextmanager
    def _tx(self):
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        else:
            self._db.execute("COMMIT")

    def _audit(self, principal: str, scope, request_id: str, action: str,
               task_id, outcome: str) -> None:
        self._db.execute(
            "INSERT INTO audit (at, principal, scope, request_id, action,"
            " task_id, outcome) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (format_timestamp(self._now()), principal, scope, request_id,
             action, task_id, outcome))

    @staticmethod
    def _request_id(request_id) -> str:
        return validate_id(request_id, "request_id") if request_id is not None \
            else f"req-{uuid.uuid4().hex}"

    def _require_scope(self, principal: Principal, scope: str, request_id: str,
                       action: str, task_id=None) -> None:
        if scope not in principal.scopes:
            refusal = Refusal("SCOPE_DENIED", f"{scope}_scope_required",
                              f"Principal {principal.principal_id} does not hold "
                              f"the {scope} scope.")
            self._audit(principal.principal_id, scope, request_id, action,
                        task_id, refusal.code)
            raise refusal

    def _row(self, task_id: str):
        return self._db.execute("SELECT * FROM tasks WHERE task_id = ?",
                                (task_id,)).fetchone()

    def _require_row(self, task_id: str):
        row = self._row(task_id)
        if row is None:
            raise Refusal("NOT_FOUND", "task_not_found", "No task under that identifier.")
        return row

    @staticmethod
    def _task_dict(row) -> dict:
        return {
            "schema": "btse-task/v1",
            "task_id": row["task_id"],
            "intent": row["intent"],
            "infohash": row["infohash"],
            "vantage_id": row["vantage_id"],
            "vantage_epoch": row["vantage_epoch"],
            "idempotency_key": row["idempotency_key"],
            "principal": row["principal"],
            "state": row["state"],
            "cancel_intent": bool(row["cancel_intent"]),
            "dispatching": bool(row["dispatching"]),
            "spec": json.loads(row["spec_json"]),
            "result_id": row["result_id"],
            "cause": row["cause"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "terminal_at": row["terminal_at"],
        }

    def _set_state(self, task_id: str, state: str, cause=None, **columns) -> None:
        now = format_timestamp(self._now())
        assignments = {"state": state, "updated_at": now, **columns}
        if state in TERMINAL_STATES:
            assignments["terminal_at"] = now
            assignments["dispatching"] = 0
        if cause is not None:
            assignments["cause"] = cause
        clause = ", ".join(f"{name} = ?" for name in assignments)
        self._db.execute(f"UPDATE tasks SET {clause} WHERE task_id = ?",
                         (*assignments.values(), task_id))

    # -- crash-boundary recovery (F5) --------------------------------------

    def _quarantine(self, row, reason: str, now: str) -> None:
        # Raw values may be blobs or other torn types; quarantine must
        # never itself fail and prevent start.
        raw = {key: row[key] if isinstance(row[key], (str, int, float))
               or row[key] is None else repr(row[key])
               for key in row.keys() if key != "_rowid"}
        with self._tx():
            self._db.execute(
                "INSERT INTO quarantine (at, reason, raw) VALUES (?, ?, ?)",
                (now, reason, canonical_json(raw)[:65_536]))
            # By rowid, never task_id: a legacy store can hold NULL (or a
            # blob) in a TEXT primary key, and ``task_id = NULL`` deletes
            # nothing, leaving the poison row in place (H3).
            self._db.execute("DELETE FROM tasks WHERE rowid = ?",
                             (row["_rowid"],))
            self._audit("kernel", None, "recovery", "quarantine",
                        row["task_id"] if isinstance(row["task_id"], str) else None,
                        reason)

    def _recover(self) -> None:
        now = format_timestamp(self._now())
        for row in self._db.execute(
                "SELECT rowid AS _rowid, * FROM tasks").fetchall():
            try:
                self._check_row(row)
            except Exception as exc:
                # Deliberately broad, and only here: _check_row is pure
                # validation of one untrusted stored row (no database
                # access), so any failure it can raise -- Refusal,
                # OverflowError, RecursionError, a validator TypeError --
                # is that row's defect, recorded as its quarantine reason.
                # Database failures below are not caught.
                self._quarantine(
                    row, exc.reason if isinstance(exc, Refusal)
                    else "torn_record", now)
                continue  # one torn record does not prevent start
        # Duplicate result IDs are ambiguous evidence (H1): no row of a
        # duplicated set is kept by arbitrary choice.
        seen = {}
        for row in self._db.execute(
                "SELECT rowid AS _rowid, * FROM tasks"
                " WHERE result_id IS NOT NULL").fetchall():
            seen.setdefault(row["result_id"], []).append(row)
        for rows in seen.values():
            if len(rows) > 1:
                for row in rows:
                    self._quarantine(row, "torn_duplicate_result_id", now)
        for row in self._db.execute("SELECT * FROM tasks").fetchall():
            with self._tx():
                if row["state"] == "RUNNING":
                    # Work may or may not have happened.  UNKNOWN, with the
                    # cause preserved, and no automatic retry -- including
                    # when a cancel was pending, because cancellation of
                    # running work cannot be proved after a crash.
                    self._set_state(row["task_id"], "UNKNOWN", cause="crash_recovery")
                    self._audit("kernel", None, "recovery", "recover",
                                row["task_id"], "UNKNOWN")
                elif row["state"] == "QUEUED" and row["cancel_intent"]:
                    self._set_state(row["task_id"], "CANCELLED", cause="cancel_requested")
                    self._audit("kernel", None, "recovery", "recover",
                                row["task_id"], "CANCELLED")
                elif row["state"] == "QUEUED" and row["dispatching"]:
                    # Dispatch precedes any engine call by construction, so a
                    # torn dispatch is safely resumable as plain QUEUED.
                    self._db.execute(
                        "UPDATE tasks SET dispatching = 0, updated_at = ?"
                        " WHERE task_id = ?", (now, row["task_id"]))
                    self._audit("kernel", None, "recovery", "recover",
                                row["task_id"], "QUEUED")

    @staticmethod
    def _torn(reason: str):
        return Refusal("INVALID_REQUEST", reason)

    @classmethod
    def _row_timestamp(cls, value, field: str) -> datetime:
        try:
            return _bounded_timestamp(value, field)
        except Refusal:
            raise cls._torn("torn_timestamps") from None

    @classmethod
    def _row_json(cls, value, limit: int, reason: str):
        """Stored JSON under its contract byte bound (H3).

        The bound is checked before parsing, and nesting deep enough to
        exhaust the parser inside the bound is a torn row, not an uncaught
        ``RecursionError`` at start.
        """
        if not isinstance(value, str) or len(value) > limit:
            raise cls._torn(reason)
        try:
            if len(value.encode("utf-8")) > limit:
                raise cls._torn(reason)
            return json.loads(value)
        except Refusal:
            raise
        except (ValueError, RecursionError):
            raise cls._torn(reason) from None

    @classmethod
    def _check_row(cls, row) -> None:
        """Deep torn-row check (H3).

        State, flag, and column domains; request/spec shape and digest;
        state/result/cause/claim coherence; and a stored result fully
        re-validated and bound to its task.  A row that survives this can
        be read without poisoning ``get_task``.  Vantage budgets and
        validity are not re-judged here: the vantage may legitimately be
        absent or re-admitted at a new epoch, and history stays readable.
        Cross-row basis equality is likewise not re-judged.
        """
        if not isinstance(row["task_id"], str):
            # NULL/blob identity in a legacy store; quarantined here, by
            # rowid, before it can consume capacity or enter a duplicate
            # result set beside a sound row.
            raise cls._torn("torn_identity")
        if row["state"] not in TASK_STATES:
            raise cls._torn("torn_state")
        if row["intent"] not in INTENTS:
            raise cls._torn("torn_intent")
        for flag in ("cancel_intent", "dispatching"):
            if type(row[flag]) is not int or row[flag] not in (0, 1):
                raise cls._torn("torn_flags")
        if type(row["vantage_epoch"]) is not int \
                or not 1 <= row["vantage_epoch"] <= 2**31 - 1:
            raise cls._torn("torn_columns")
        if validate_infohash(row["infohash"]) != row["infohash"]:
            raise cls._torn("torn_columns")
        validate_id(row["vantage_id"], "vantage_id")
        validate_id(row["principal"], "principal")
        key = row["idempotency_key"]
        if not isinstance(key, str) or not 1 <= len(key) <= 200 \
                or any(ord(c) < 32 or ord(c) == 127 for c in key):
            raise cls._torn("torn_columns")
        created = cls._row_timestamp(row["created_at"], "created_at")
        cls._row_timestamp(row["updated_at"], "updated_at")
        request = cls._row_json(row["request_json"], MAX_REQUEST_BYTES,
                                "torn_spec")
        spec = cls._row_json(row["spec_json"], MAX_REQUEST_BYTES, "torn_spec")
        if not isinstance(request, dict) or not isinstance(spec, dict):
            raise cls._torn("torn_spec")
        common = {"principal", "intent", "infohash", "vantage_id",
                  "idempotency_key"}
        extra = {"budget_seconds", "want_metadata"} \
            if request.get("intent") == "observe" else {
                "observation_id", "acknowledge_metadata_fetch",
                "expected_manifest_sha256"}
        if request.get("intent") not in INTENTS \
                or set(request) != common | extra:
            raise cls._torn("torn_request")
        if row["task_id"] != task_identity(request["intent"], request["infohash"],
                                           request["vantage_id"],
                                           request["idempotency_key"]):
            raise cls._torn("torn_identity")
        if (row["intent"], row["infohash"], row["vantage_id"],
                row["idempotency_key"], row["principal"]) != (
                request["intent"], request["infohash"], request["vantage_id"],
                request["idempotency_key"], request["principal"]):
            raise cls._torn("torn_columns")
        if row["spec_sha256"] != _spec_digest(row["task_id"], row["vantage_epoch"],
                                              request, spec):
            raise cls._torn("torn_spec_digest")
        # Request/spec values, even when the unkeyed digest was recomputed.
        if row["intent"] == "observe":
            if type(request["budget_seconds"]) is not int \
                    or not 1 <= request["budget_seconds"] <= 3600 \
                    or not isinstance(request["want_metadata"], bool) \
                    or set(spec) != {"budget_seconds", "requested_budget_seconds",
                                     "want_metadata"} \
                    or type(spec["budget_seconds"]) is not int \
                    or not 1 <= spec["budget_seconds"] <= request["budget_seconds"] \
                    or spec["requested_budget_seconds"] != request["budget_seconds"] \
                    or spec["want_metadata"] is not request["want_metadata"]:
                raise cls._torn("torn_spec")
        else:
            expected = request["expected_manifest_sha256"]
            if (request["observation_id"] is not None
                    and validate_id(request["observation_id"], "observation_id")
                    != request["observation_id"]) \
                    or not isinstance(request["acknowledge_metadata_fetch"], bool) \
                    or (expected is not None and not (
                        isinstance(expected, str) and len(expected) == 64
                        and all(c in "0123456789abcdef" for c in expected))) \
                    or (request["observation_id"] is None
                        and not request["acknowledge_metadata_fetch"]) \
                    or spec != {name: request[name] for name in (
                        "observation_id", "acknowledge_metadata_fetch",
                        "expected_manifest_sha256")}:
                raise cls._torn("torn_spec")
        # State coherence.
        state = row["state"]
        if state in TERMINAL_STATES:
            cls._row_timestamp(row["terminal_at"], "terminal_at")
        elif row["terminal_at"] is not None:
            raise cls._torn("torn_coherence")
        if row["dispatching"] and state != "QUEUED":
            raise cls._torn("torn_coherence")
        if state in ("UNKNOWN", "CANCELLED"):
            validate_id(row["cause"], "cause")
        elif row["cause"] is not None:
            raise cls._torn("torn_coherence")
        if (state == "VERIFIED" and row["cancel_intent"]) \
                or (state == "CANCELLED" and not row["cancel_intent"]):
            raise cls._torn("torn_coherence")
        claimed = cls._row_timestamp(row["claimed_at"], "claimed_at") \
            if row["claimed_at"] is not None else None
        if (state == "QUEUED") != (claimed is None) and state != "CANCELLED":
            raise cls._torn("torn_coherence")
        if state != "VERIFIED":
            if row["result_json"] is not None or row["result_id"] is not None:
                raise cls._torn("torn_result")
            return
        if row["result_id"] is None:
            raise cls._torn("torn_result")
        record = cls._row_json(row["result_json"], MAX_RECORD_BYTES,
                               "torn_result")
        skew = timedelta(seconds=_CLOCK_SKEW_SECONDS)
        if row["intent"] == "observe":
            record = validate_observation(record)
            if record["observation_id"] != row["result_id"] \
                    or (record["infohash"], record["vantage_id"],
                        record["vantage_epoch"], record["principal"]) != (
                        row["infohash"], row["vantage_id"],
                        row["vantage_epoch"], row["principal"]) \
                    or record["budget_seconds"] != spec["budget_seconds"] \
                    or record["evidence_level"] == "POLICY_BLOCKED" \
                    or ("bep9_metadata" in record["methods"]
                        and not spec["want_metadata"]):
                raise cls._torn("torn_result_binding")
            started = cls._row_timestamp(record["started_at"], "started_at")
            finished = cls._row_timestamp(record["finished_at"], "finished_at")
            # Expiry only via the TTL difference below (see _TIMESTAMP_MAX).
            expires = parse_timestamp(record["expires_at"], "expires_at")
            if started < created - skew or started < claimed - skew \
                    or finished > claimed + timedelta(
                        seconds=spec["budget_seconds"]
                        + _TEARDOWN_SLACK_SECONDS + _CLOCK_SKEW_SECONDS) \
                    or not 1 <= (expires - finished).total_seconds() <= 3600:
                raise cls._torn("torn_result_times")
        else:
            record = validate_artifact(record)
            if record["artifact_id"] != row["result_id"] \
                    or (record["task_id"], record["infohash"],
                        record["vantage_id"], record["vantage_epoch"],
                        record["observation_id"]) != (
                        row["task_id"], row["infohash"], row["vantage_id"],
                        row["vantage_epoch"], spec["observation_id"]) \
                    or record["consumer_ack"] is not None \
                    or (spec["expected_manifest_sha256"] is not None
                        and spec["expected_manifest_sha256"]
                        != record["manifest_sha256"]):
                raise cls._torn("torn_result_binding")
            cls._row_timestamp(record["finished_at"], "finished_at")
            if cls._row_timestamp(record["started_at"], "started_at") \
                    < claimed - skew:
                raise cls._torn("torn_result_times")

    def quarantined(self) -> list[dict]:
        """Operator view of quarantined records (reasons only, not raw rows)."""
        with self._lock:
            return [{"at": r["at"], "reason": r["reason"]} for r in self._db.execute(
                "SELECT at, reason FROM quarantine ORDER BY id")]

    # -- vantage preflight: fail closed, no sockets, no fallback ----------

    def preflight(self, vantage_id: str, intent: str, expected_epoch=None,
                  want_metadata: bool = False) -> dict:
        now = self._now()
        vantage = self._vantages.get(vantage_id)
        if vantage is None:
            raise Refusal("POLICY_BLOCKED", "vantage_absent",
                          f"No owner-installed vantage {vantage_id!r}; owner "
                          "admission is required. No fallback was attempted.")
        if expected_epoch is not None and vantage["epoch"] != expected_epoch:
            raise Refusal("POLICY_BLOCKED", "vantage_epoch_mismatch",
                          "The vantage epoch changed since admission; the task "
                          "stays pinned to its epoch and is not rerouted.")
        if now < parse_timestamp(vantage["valid_from"], "valid_from"):
            raise Refusal("POLICY_BLOCKED", "vantage_not_yet_valid")
        if now >= parse_timestamp(vantage["valid_until"], "valid_until"):
            raise Refusal("POLICY_BLOCKED", "vantage_expired",
                          f"Vantage expired {vantage['valid_until']}; owner "
                          "re-admission is required.")
        attestation = vantage["attestation"]
        if not attestation["ok"]:
            raise Refusal("POLICY_BLOCKED", "attestation_failed")
        age = (now - parse_timestamp(attestation["checked_at"], "checked_at")).total_seconds()
        if age < 0 or age > attestation["max_age_seconds"]:
            raise Refusal("POLICY_BLOCKED", "attestation_stale",
                          "Placement attestation is outside its admitted age.")
        protocols = vantage["protocols"]
        # Acquisition needs DHT too (B4): this slice is DHT-only discovery
        # with no retained endpoints, so there is no other way to peers.
        if intent in ("observe", "acquire") and not protocols["dht_udp"]:
            raise Refusal("POLICY_BLOCKED", "protocol_not_admitted",
                          "DHT is not admitted on this vantage.")
        if (intent == "acquire" or want_metadata) and not (
                protocols["peer_tcp"] or protocols["peer_utp"]):
            raise Refusal("POLICY_BLOCKED", "protocol_not_admitted",
                          "No peer protocol is admitted on this vantage.")
        return json.loads(canonical_json(vantage))

    # -- admission ----------------------------------------------------------

    def admit(self, principal: Principal, request: dict, request_id=None) -> dict:
        request_id = self._request_id(request_id)
        with self._lock:
            normalised, discarded = validate_request(request)
            intent = normalised["intent"]
            self._require_scope(principal, intent, request_id, "admit")
            try:
                return self._admit(principal, normalised, discarded, request_id)
            except Refusal as refusal:
                self._audit(principal.principal_id, intent, request_id, "admit",
                            None, refusal.code)
                raise

    def _admit(self, principal, normalised, discarded, request_id) -> dict:
        if normalised["vantage_id"] is None:
            if not self._vantages:
                raise Refusal("POLICY_BLOCKED", "vantage_absent",
                              "No vantage is installed; owner admission is required.")
            if len(self._vantages) > 1:
                raise Refusal("INVALID_REQUEST", "vantage_required",
                              "Name a vantage_id when more than one is admitted.")
            normalised["vantage_id"] = next(iter(self._vantages))
        fingerprint = {"principal": principal.principal_id, **normalised}

        existing = self._db.execute(
            "SELECT * FROM tasks WHERE idempotency_key = ?",
            (normalised["idempotency_key"],)).fetchone()
        if existing is not None:
            if json.loads(existing["request_json"]) != fingerprint:
                raise Refusal("CONFLICT", "idempotency_key_reused",
                              "This idempotency key already names a different "
                              "specification; it is never silently reused.")
            # Same key, same spec: the same task, even if terminal or if the
            # vantage has since expired.  Idempotency re-runs nothing.
            self._audit(principal.principal_id, normalised["intent"], request_id,
                        "admit", existing["task_id"], "idempotent")
            return {"task": self._task_dict(existing), "idempotent": True,
                    "discarded_magnet_hints": discarded}

        vantage = self.preflight(
            normalised["vantage_id"], normalised["intent"],
            want_metadata=normalised.get("want_metadata", False))
        if normalised["intent"] == "observe":
            spec = {
                "budget_seconds": min(normalised["budget_seconds"],
                                      vantage["budgets"]["max_probe_seconds"]),
                "requested_budget_seconds": normalised["budget_seconds"],
                "want_metadata": normalised["want_metadata"],
            }
        else:
            spec = {name: normalised[name] for name in (
                "observation_id", "acknowledge_metadata_fetch",
                "expected_manifest_sha256")}
            if spec["observation_id"] is not None:
                self._check_observation_basis(normalised, spec, vantage)

        task_id = task_identity(normalised["intent"], normalised["infohash"],
                                normalised["vantage_id"],
                                normalised["idempotency_key"])
        now = format_timestamp(self._now())
        with self._tx():  # intent-first: task, spec, and audit commit together
            active = self._db.execute(
                "SELECT COUNT(*) FROM tasks WHERE state IN ('QUEUED', 'RUNNING')"
            ).fetchone()[0]
            if active >= self._max_active:
                raise Refusal("CAPACITY_EXCEEDED", "active_capacity_full",
                              f"{active} active tasks; terminal tombstones do "
                              "not count against capacity.")
            self._db.execute(
                "INSERT INTO tasks (task_id, idempotency_key, intent, infohash,"
                " vantage_id, vantage_epoch, principal, state, request_json,"
                " spec_json, spec_sha256, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 'QUEUED', ?, ?, ?, ?, ?)",
                (task_id, normalised["idempotency_key"], normalised["intent"],
                 normalised["infohash"], normalised["vantage_id"],
                 vantage["epoch"], principal.principal_id,
                 canonical_json(fingerprint), canonical_json(spec),
                 _spec_digest(task_id, vantage["epoch"], fingerprint, spec),
                 now, now))
            self._audit(principal.principal_id, normalised["intent"], request_id,
                        "admit", task_id, "QUEUED")
        return {"task": self._task_dict(self._row(task_id)), "idempotent": False,
                "discarded_magnet_hints": discarded}

    def _stored_observation(self, observation_id: str) -> dict:
        row = self._db.execute(
            "SELECT * FROM tasks WHERE result_id = ? AND intent = 'observe'"
            " AND state = 'VERIFIED'", (observation_id,)).fetchone()
        if row is None or row["result_json"] is None:
            raise Refusal("OBSERVATION_NOT_VERIFIED", "observation_absent")
        return validate_observation(json.loads(row["result_json"]))

    def _check_observation_basis(self, normalised, spec, vantage) -> None:
        observation = self._stored_observation(spec["observation_id"])
        if observation["evidence_level"] != "METADATA_VERIFIED":
            raise Refusal("OBSERVATION_NOT_VERIFIED", "evidence_below_metadata",
                          "Cached counts, peers, and empty samples are not a "
                          "manifest; evidence is never inferred upward.")
        if observation["infohash"] != normalised["infohash"] \
                or observation["vantage_id"] != normalised["vantage_id"]:
            raise Refusal("OBSERVATION_NOT_VERIFIED", "observation_mismatch")
        if observation["vantage_epoch"] != vantage["epoch"]:
            # Old observations stay attributable to their epoch (B3); a
            # re-admitted vantage needs a fresh observation, not history.
            raise Refusal("OBSERVATION_NOT_VERIFIED", "observation_epoch_mismatch",
                          "The observation belongs to a different vantage epoch; "
                          "re-observe under the current epoch.")
        if observation_freshness(observation, self._now()) == "STALE":
            raise Refusal("OBSERVATION_NOT_VERIFIED", "observation_stale",
                          "The observation has expired; re-observe rather than "
                          "acting on history.")
        metadata = observation["metadata"]
        if spec["expected_manifest_sha256"] is not None and \
                spec["expected_manifest_sha256"] != metadata["manifest_sha256"]:
            raise Refusal("INVALID_REQUEST", "manifest_pin_mismatch")
        if metadata["total_bytes"] > vantage["budgets"]["max_torrent_bytes"] \
                or metadata["file_count"] > vantage["budgets"]["max_files"]:
            raise Refusal("MANIFEST_POLICY_EXCEEDED", "manifest_over_budget",
                          "Verified manifest exceeds the vantage byte/file "
                          "budget; refused before any payload work.")

    # -- reads, cancel ------------------------------------------------------

    def get_task(self, principal: Principal, task_id: str, request_id=None) -> dict:
        request_id = self._request_id(request_id)
        with self._lock:
            self._require_scope(principal, "read", request_id, "read", task_id)
            row = self._require_row(task_id)
            task = self._task_dict(row)
            if row["result_json"] is not None:
                result = json.loads(row["result_json"])
                task["result"] = result
                if row["intent"] == "observe":
                    task["freshness"] = observation_freshness(result, self._now())
            self._audit(principal.principal_id, "read", request_id, "read",
                        task_id, "ok")
            return task

    def cancel(self, principal: Principal, task_id: str, request_id=None) -> dict:
        request_id = self._request_id(request_id)
        with self._lock:
            self._require_scope(principal, "cancel", request_id, "cancel", task_id)
            row = self._require_row(task_id)
            if row["state"] == "CANCELLED":
                return self._task_dict(row)  # idempotent
            if row["state"] in TERMINAL_STATES:
                refusal = Refusal("TASK_TERMINAL", "already_terminal")
                self._audit(principal.principal_id, "cancel", request_id,
                            "cancel", task_id, refusal.code)
                raise refusal
            with self._tx():
                # Durable intent first, in every non-terminal window --
                # including dispatch (F10) and RUNNING, where the worker
                # must acknowledge before the task may read CANCELLED.
                self._db.execute(
                    "UPDATE tasks SET cancel_intent = 1, updated_at = ?"
                    " WHERE task_id = ?",
                    (format_timestamp(self._now()), task_id))
                if row["state"] == "QUEUED" and not row["dispatching"]:
                    self._set_state(task_id, "CANCELLED", cause="cancel_requested")
                self._audit(principal.principal_id, "cancel", request_id,
                            "cancel", task_id, "cancel_intent")
            return self._task_dict(self._row(task_id))

    # -- worker-facing transitions (no transport, no engine in S0) --------

    def begin_dispatch(self, task_id: str) -> dict:
        with self._lock:
            row = self._require_row(task_id)
            if row["state"] != "QUEUED" or row["dispatching"]:
                raise Refusal("INVALID_TRANSITION", "not_dispatchable",
                              f"A {row['state']} task cannot be dispatched; "
                              "UNKNOWN is never auto-retried.")
            spec = json.loads(row["spec_json"])
            # Preflight before any session could exist.  A blocked task
            # stays QUEUED -- known not to have run, cancellable, unrouted.
            self.preflight(row["vantage_id"], row["intent"],
                           expected_epoch=row["vantage_epoch"],
                           want_metadata=spec.get("want_metadata", False))
            with self._tx():
                if row["cancel_intent"]:
                    self._set_state(task_id, "CANCELLED", cause="cancel_requested")
                else:
                    self._db.execute(
                        "UPDATE tasks SET dispatching = 1, updated_at = ?"
                        " WHERE task_id = ?",
                        (format_timestamp(self._now()), task_id))
                self._audit("kernel", None, "worker", "begin_dispatch",
                            task_id, "ok")
            return self._task_dict(self._row(task_id))

    def finish_dispatch(self, task_id: str) -> dict:
        with self._lock:
            row = self._require_row(task_id)
            if row["state"] != "QUEUED" or not row["dispatching"]:
                raise Refusal("INVALID_TRANSITION", "not_dispatching")
            if not row["cancel_intent"]:
                # Re-preflight (B4): placement work can hold this window
                # across a vantage expiry or attestation going stale, and
                # begin_dispatch's check does not cover that.  Blocked work
                # returns to plain QUEUED with its audit, like capacity.
                spec = json.loads(row["spec_json"])
                try:
                    vantage = self.preflight(
                        row["vantage_id"], row["intent"],
                        expected_epoch=row["vantage_epoch"],
                        want_metadata=spec.get("want_metadata", False))
                except Refusal as refusal:
                    with self._tx():
                        self._db.execute(
                            "UPDATE tasks SET dispatching = 0, updated_at = ?"
                            " WHERE task_id = ?",
                            (format_timestamp(self._now()), task_id))
                        self._audit("kernel", None, "worker", "finish_dispatch",
                                    task_id, refusal.code)
                    raise
            with self._tx():
                if row["cancel_intent"]:
                    # The busy-window cancel wins before any engine call.
                    self._set_state(task_id, "CANCELLED", cause="cancel_requested")
                    self._audit("kernel", None, "worker", "finish_dispatch",
                                task_id, "CANCELLED")
                    return self._task_dict(self._row(task_id))
                running = self._db.execute(
                    "SELECT COUNT(*) FROM tasks WHERE state = 'RUNNING'"
                    " AND vantage_id = ?", (row["vantage_id"],)).fetchone()[0]
                if running >= vantage["budgets"]["max_concurrent_tasks"]:
                    # Commit the un-dispatch and its audit, then refuse:
                    # raising inside the transaction would roll both back.
                    self._db.execute(
                        "UPDATE tasks SET dispatching = 0 WHERE task_id = ?",
                        (task_id,))
                    self._audit("kernel", None, "worker", "finish_dispatch",
                                task_id, "CAPACITY_EXCEEDED")
                    full = True
                else:
                    full = False
                    # N1: the claim time is recorded here, after placement
                    # and re-preflight, and completion is judged against it.
                    self._set_state(task_id, "RUNNING", dispatching=0,
                                    claimed_at=format_timestamp(self._now()))
                    self._audit("kernel", None, "worker", "finish_dispatch",
                                task_id, "RUNNING")
            if full:
                raise Refusal("CAPACITY_EXCEEDED", "vantage_concurrency_full")
            return self._task_dict(self._row(task_id))

    def claim(self, task_id: str) -> dict:
        task = self.begin_dispatch(task_id)
        return task if task["state"] != "QUEUED" else self.finish_dispatch(task_id)

    def _completion_vantage(self, row) -> dict:
        """The installed vantage a completion is judged against, or refuse.

        A task was claimed under an installed vantage at its pinned epoch;
        if that vantage is no longer installed as claimed, work times and
        budgets cannot be judged, so completion fails closed.
        """
        vantage = self._vantages.get(row["vantage_id"])
        if vantage is None:
            raise Refusal("POLICY_BLOCKED", "vantage_absent",
                          "The claimed vantage is not installed; the record "
                          "cannot be judged against its validity or budgets.")
        if vantage["epoch"] != row["vantage_epoch"]:
            raise Refusal("POLICY_BLOCKED", "vantage_epoch_mismatch",
                          "The vantage epoch changed since the claim.")
        return vantage

    def _check_work_window(self, row, record: dict, vantage: dict, label: str,
                           budget_seconds=None) -> None:
        """Bind recorded work to its claim and vantage validity (N1).

        Work may not predate the claim, be future-dated, or fall outside
        the vantage validity interval, beyond a small clock skew.  A probe
        must also finish inside claim + budget + teardown slack + skew, so
        a task claimed legitimately and completed days later cannot read
        VERIFIED/CURRENT.  The acquire contract carries no duration
        budget, so acquisition is bounded by claim and validity only.
        A record of work honestly done inside the window but submitted
        late is still accepted; an observation then reads STALE.
        """
        now = self._now()
        if not _TIMESTAMP_MIN <= now <= _TIMESTAMP_MAX:
            raise Refusal("INVALID_REQUEST", "timestamp_out_of_range",
                          "The kernel clock is outside the supported "
                          "1970..2100 range; work times cannot be judged.")
        skew = timedelta(seconds=_CLOCK_SKEW_SECONDS)
        # Every edge below is range-bounded before skew/budget arithmetic,
        # so an extreme record, row, or vantage is a Refusal, never a raw
        # OverflowError (H3).
        started = _bounded_timestamp(record["started_at"], "started_at")
        finished = _bounded_timestamp(record["finished_at"], "finished_at")
        if started > now + skew or finished > now + skew:
            raise Refusal("INVALID_REQUEST", f"{label}_future_dated",
                          "The record is dated after the kernel clock "
                          "(beyond clock skew).")
        if label == "observation" and started < _bounded_timestamp(
                row["created_at"], "created_at") - skew:
            raise Refusal("INVALID_REQUEST", "observation_predates_task",
                          "The observation started before its task existed "
                          "(beyond clock skew).")
        if row["claimed_at"] is None:
            raise Refusal("INVALID_REQUEST", "work_without_claim",
                          "A running task without a recorded claim time "
                          "cannot be completed.")
        claimed = _bounded_timestamp(row["claimed_at"], "claimed_at")
        if started < claimed - skew:
            raise Refusal("INVALID_REQUEST", f"{label}_predates_claim",
                          "The recorded work started before this task was "
                          "claimed (beyond clock skew).")
        if started < _bounded_timestamp(vantage["valid_from"], "valid_from") - skew \
                or finished > _bounded_timestamp(
                    vantage["valid_until"], "valid_until") + skew:
            raise Refusal("INVALID_REQUEST", f"{label}_outside_vantage_validity",
                          "The recorded work falls outside the vantage "
                          "validity interval (beyond clock skew).")
        if budget_seconds is not None and finished > claimed + timedelta(
                seconds=budget_seconds + _TEARDOWN_SLACK_SECONDS
                + _CLOCK_SKEW_SECONDS):
            raise Refusal("INVALID_REQUEST", f"{label}_outside_claimed_window",
                          "The probe finished after claim + budget + "
                          "teardown slack + clock skew.")

    @staticmethod
    def _check_work_budgets(record: dict, vantage: dict) -> None:
        """Judge an observation's recorded work against vantage budgets (H2).

        Probe seconds are already judged by the validator and the claimed
        window; concurrency at dispatch; torrent bytes/files at acquisition
        admission and completion.  Here: peers contacted, and the optional
        rate budget on the recorded aggregate (bytes in + out over elapsed
        seconds).  An artifact record carries no network byte counters, so
        acquisition rate cannot be kernel-judged in this contract; a real
        engine/placement must enforce it, and that is NOT_RUN.
        """
        budgets = vantage["budgets"]
        work = record["work"]
        if work["peers_contacted"] > budgets["max_peers_contacted"]:
            raise Refusal("INVALID_REQUEST", "work_budget_exceeded",
                          "peers_contacted exceeds the vantage "
                          "max_peers_contacted budget.")
        rate = budgets.get("max_bytes_per_second")
        if rate is not None and work["bytes_in"] + work["bytes_out"] \
                > rate * record["elapsed_seconds"]:
            raise Refusal("INVALID_REQUEST", "work_budget_exceeded",
                          "Recorded bytes over elapsed seconds exceed the "
                          "vantage max_bytes_per_second budget.")

    def _bind_observation_times(self, row, record: dict, vantage: dict,
                                spec: dict) -> dict:
        """Judge an observation's times (B1, N1) and stamp kernel expiry.

        The validator has already required elapsed, duration, and budget to
        agree.  The work window is checked against the kernel clock, the
        recorded claim, and vantage validity, and expires_at is stamped by
        kernel policy over whatever the engine asserted.
        """
        self._check_work_window(row, record, vantage, "observation",
                                budget_seconds=spec["budget_seconds"])
        finished = _bounded_timestamp(record["finished_at"], "finished_at")
        record["expires_at"] = format_timestamp(
            finished + timedelta(seconds=self._observation_ttl))
        return record

    def _check_artifact_basis(self, row, spec, record: dict) -> None:
        """Bind an artifact to its basis observation, pin or no pin (B3).

        Same infohash should imply the same manifest, but these are records
        an engine asserted; the kernel is where that is enforced.  Freshness
        was judged at admission and is not re-judged here: acquisition may
        legitimately outlast the observation TTL.
        """
        observation = self._stored_observation(spec["observation_id"])
        if observation["evidence_level"] != "METADATA_VERIFIED" \
                or (observation["infohash"], observation["vantage_id"],
                    observation["vantage_epoch"]) != (
                    row["infohash"], row["vantage_id"], row["vantage_epoch"]):
            raise Refusal("OBSERVATION_NOT_VERIFIED", "observation_mismatch")
        metadata = observation["metadata"]
        files = [{name: entry[name]
                  for name in ("index", "size_bytes", "display_name")}
                 for entry in record["files"]]
        if record["manifest_sha256"] != metadata["manifest_sha256"] \
                or files != metadata["files"] \
                or record["total_verified_bytes"] != metadata["total_bytes"] \
                or record["verification"]["piece_count"] != metadata["piece_count"]:
            raise Refusal("INVALID_REQUEST", "artifact_basis_mismatch",
                          "Artifact manifest, files, or geometry differ from "
                          "the basis observation.")

    def complete(self, task_id: str, record: dict) -> dict:
        """Record a validated observation/artifact and mark VERIFIED.

        VERIFIED is a task state, not an evidence claim: for ``observe`` it
        means the observation record was validated and stored at exactly
        its own evidence level; for ``acquire`` the artifact validator
        already requires every piece verified.
        """
        with self._lock:
            row = self._require_row(task_id)
            if row["state"] != "RUNNING":
                raise Refusal("INVALID_TRANSITION", "not_running")
            if row["cancel_intent"]:
                with self._tx():
                    self._set_state(task_id, "CANCELLED", cause="cancel_requested")
                    self._audit("kernel", None, "worker", "complete",
                                task_id, "CANCELLED")
                return self._task_dict(self._row(task_id))
            spec = json.loads(row["spec_json"])
            if row["intent"] == "observe":
                record = validate_observation(record)
                result_id = record["observation_id"]
                if (record["infohash"], record["vantage_id"],
                        record["vantage_epoch"], record["principal"]) != (
                        row["infohash"], row["vantage_id"],
                        row["vantage_epoch"], row["principal"]) \
                        or record["budget_seconds"] != spec["budget_seconds"]:
                    raise Refusal("INVALID_REQUEST", "result_mismatch",
                                  "Observation does not bind this task, vantage, "
                                  "epoch, principal, and budget.")
                if record["evidence_level"] == "POLICY_BLOCKED":
                    raise Refusal("INVALID_REQUEST", "policy_blocked_not_engine_result",
                                  "Preflight refuses blocked work before dispatch; "
                                  "POLICY_BLOCKED is not a completable engine result.")
                if "bep9_metadata" in record["methods"] and not spec["want_metadata"]:
                    raise Refusal("INVALID_REQUEST", "evidence_beyond_intent",
                                  "Metadata was not requested; a probe may not "
                                  "quietly do more work than its intent.")
                vantage = self._completion_vantage(row)
                self._check_work_budgets(record, vantage)
                record = self._bind_observation_times(row, record, vantage, spec)
            else:
                record = validate_artifact(record)
                result_id = record["artifact_id"]
                if (record["task_id"], record["infohash"], record["vantage_id"],
                        record["vantage_epoch"], record["observation_id"]) != (
                        task_id, row["infohash"], row["vantage_id"],
                        row["vantage_epoch"], spec["observation_id"]) \
                        or record["consumer_ack"] is not None:
                    raise Refusal("INVALID_REQUEST", "result_mismatch",
                                  "Artifact does not bind this task, or arrived "
                                  "pre-acknowledged.")
                if spec["expected_manifest_sha256"] is not None and \
                        spec["expected_manifest_sha256"] != record["manifest_sha256"]:
                    raise Refusal("INVALID_REQUEST", "manifest_pin_mismatch")
                if spec["observation_id"] is not None:
                    self._check_artifact_basis(row, spec, record)
                # The acknowledge-metadata-fetch path has no basis record and
                # no recorded metadata checkpoint in S0, so the budget check
                # below is post hoc there, not pre-payload (B3); S4 must
                # record that checkpoint before transfer.
                vantage = self._completion_vantage(row)
                self._check_work_window(row, record, vantage, "artifact")
                if record["total_verified_bytes"] \
                        > vantage["budgets"]["max_torrent_bytes"] \
                        or len(record["files"]) > vantage["budgets"]["max_files"]:
                    raise Refusal("MANIFEST_POLICY_EXCEEDED", "manifest_over_budget")
            with self._tx():
                # H1: a result ID names exactly one stored record, across
                # observations and artifacts; the unique index is backstop.
                if self._db.execute(
                        "SELECT 1 FROM tasks WHERE result_id = ?",
                        (result_id,)).fetchone() is not None:
                    raise Refusal("INVALID_REQUEST", "duplicate_result_id",
                                  "This result ID already names a record "
                                  "in the live store.")
                self._set_state(task_id, "VERIFIED",
                                result_json=canonical_json(record),
                                result_id=result_id)
                self._audit("kernel", None, "worker", "complete", task_id, "VERIFIED")
            return self._task_dict(self._row(task_id))

    def mark_unknown(self, task_id: str, cause: str) -> dict:
        with self._lock:
            row = self._require_row(task_id)
            if row["state"] != "RUNNING":
                raise Refusal("INVALID_TRANSITION", "not_running")
            validate_id(cause, "cause")
            with self._tx():
                self._set_state(task_id, "UNKNOWN", cause=cause)
                self._audit("kernel", None, "worker", "mark_unknown",
                            task_id, "UNKNOWN")
            return self._task_dict(self._row(task_id))

    def acknowledge_cancel(self, task_id: str) -> dict:
        with self._lock:
            row = self._require_row(task_id)
            if row["state"] != "RUNNING" or not row["cancel_intent"]:
                raise Refusal("INVALID_TRANSITION", "no_pending_cancel")
            with self._tx():
                self._set_state(task_id, "CANCELLED", cause="cancel_requested")
                self._audit("kernel", None, "worker", "acknowledge_cancel",
                            task_id, "CANCELLED")
            return self._task_dict(self._row(task_id))

    def run_once(self, task_id: str) -> dict:
        """Dispatch one task through the engine interface.

        In S0 the engine always refuses with ENGINE_NOT_AVAILABLE before any
        side effect, so the task returns to QUEUED.  That requeue is trusted
        only from the S0 refusing engine itself (B5): any other engine may
        have acted before refusing, failing, or returning an invalid or
        mismatched record, so those outcomes are genuinely uncertain --
        UNKNOWN with its cause, no retry, never stranded RUNNING.
        """
        task = self.claim(task_id)
        if task["state"] != "RUNNING":
            return task
        try:
            record = self._engine.execute(task)
        except Refusal as refusal:
            if refusal.code != "ENGINE_NOT_AVAILABLE" \
                    or type(self._engine) is not RefusingEngine:
                self.mark_unknown(task_id, "engine_refusal")
                raise
            with self._lock, self._tx():
                if self._row(task_id)["cancel_intent"]:
                    # A cancel recorded in the refusal window resolves now,
                    # not at some later dispatch that may never preflight.
                    self._set_state(task_id, "CANCELLED",
                                    cause="cancel_requested")
                    self._audit("kernel", None, "worker", "run_once", task_id,
                                "CANCELLED")
                else:
                    self._db.execute(
                        "UPDATE tasks SET state = 'QUEUED', dispatching = 0,"
                        " claimed_at = NULL, updated_at = ? WHERE task_id = ?",
                        (format_timestamp(self._now()), task_id))
                    self._audit("kernel", None, "worker", "run_once", task_id,
                                "ENGINE_NOT_AVAILABLE")
            raise
        except Exception:
            self.mark_unknown(task_id, "engine_error")
            raise
        try:
            return self.complete(task_id, record)
        except Exception:
            with self._lock:
                still_running = self._row(task_id)["state"] == "RUNNING"
            if still_running:
                self.mark_unknown(task_id, "engine_record_invalid")
            raise

    # -- retention (F4) and audit -------------------------------------------

    def retention_stats(self) -> dict:
        with self._lock:
            counts = {state: 0 for state in TASK_STATES}
            for row in self._db.execute(
                    "SELECT state, COUNT(*) AS n FROM tasks GROUP BY state"):
                counts[row["state"]] = row["n"]
            return {"states": counts,
                    "active": counts["QUEUED"] + counts["RUNNING"],
                    "tombstones": sum(counts[s] for s in TERMINAL_STATES),
                    "max_active_tasks": self._max_active,
                    "quarantined": len(self.quarantined())}

    def retire_tombstones(self, task_ids, *, consumer_acknowledged: bool) -> int:
        """Explicit operator eviction; never a side effect of admission.

        Retiring a tombstone also retires its idempotency memory, so it
        requires acknowledgement that a consumer/archive holds the record.
        """
        if not consumer_acknowledged:
            raise Refusal("INVALID_REQUEST", "ack_required",
                          "Tombstones are evicted only after consumer/archive ack.")
        with self._lock, self._tx():
            retired = 0
            for task_id in task_ids:
                row = self._require_row(task_id)
                if row["state"] not in TERMINAL_STATES:
                    raise Refusal("INVALID_TRANSITION", "task_still_active")
                self._db.execute("DELETE FROM tasks WHERE task_id = ?", (task_id,))
                self._audit("operator", None, "retention", "retire_tombstone",
                            task_id, "retired")
                retired += 1
            return retired

    def audit_events(self, principal: Principal, request_id=None) -> list[dict]:
        request_id = self._request_id(request_id)
        with self._lock:
            self._require_scope(principal, "read", request_id, "audit")
            return [dict(row) for row in self._db.execute(
                "SELECT at, principal, scope, request_id, action, task_id, outcome"
                " FROM audit ORDER BY id")]
