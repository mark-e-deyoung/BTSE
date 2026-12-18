"""BTSE S1 local-only input and queue over the unchanged S0 kernel.

In-process library only: no socket, listener, HTTP, transport, credential,
token, or authentication exists here.  A ``Principal`` is an unauthenticated
in-process object (the S0 interface); scopes and ownership are enforced
against it so the logic is testable, but same-UID callers can construct any
principal, and this must not be described as auth.  Binding principals to
credentials is a later, separately authorized slice.

What S1 adds around S0, without modifying it:

* byte-bounded JSON admission (``json_input``) of synthetic descriptors /
  infohashes / magnets only (``fixtures``);
* principal ownership (review M1): read/cancel/queue/audit and acquisition
  bases are own-tasks-only, cross-principal identifiers read as absent
  (including refusal ordering), descriptors are registered per principal
  plus operator-installed shared ones, queue positions are own-principal
  only, and idempotency keys are namespaced per principal before the kernel
  sees them.  A shared-capacity refusal still reveals that the queue is
  full at that moment, never a count or an identity;
* cursor pagination for queue/audit, so steady state past 100 rows is
  reachable without exposing global row numbers;
* an S1 audit of principal operations and operator worker/retirement,
  including malformed input (M2, in part), with no service-derived
  infohash, magnet, descriptor, or idempotency key in it;
* strict FIFO queue order: a sequence row is written by a trigger inside
  the kernel's own admission transaction, so order cannot be torn from the
  task it orders;
* tombstone retirement with a retired-task ledger, so a retired task (and
  its deterministic fake result ID) is never silently recreated;
* a clock sanity bound and an invalid-UTF-8 store preflight, the two S0
  reprobe caveats that fit in this layer (see README for exact scope).

The sidecar SQLite connection reads the kernel's ``tasks`` table (same-repo
coupling, documented) and owns only ``s1_*`` tables plus the queue trigger.
Worker transitions are operator methods here, never principal operations.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ._s0 import (Kernel, Principal, Refusal, RefusingEngine, canonical_json,
                  format_timestamp, task_identity, validate_id,
                  validate_request, validate_vantage)
from .fixtures import FakeEngine, descriptor_infohash, validate_descriptor
from .json_input import MAX_INPUT_BYTES, parse_json_bytes, validate_json_tree

ADMIT_SCHEMA = "btse-s1-admit/v1"
_CLOCK_MIN = datetime(1970, 1, 1, tzinfo=timezone.utc)
_CLOCK_MAX = datetime(2100, 1, 1, tzinfo=timezone.utc)
_TASK_ID = re.compile(r"^[0-9a-f]{64}$")
_HINT_NAME = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_TERMINAL = ("VERIFIED", "CANCELLED", "UNKNOWN")
# Sentinels no Principal can hold (S0 ids start alphanumeric): an actual
# principal named "operator" must not read operator audit events, and ""
# marks operator-installed shared descriptors.
_OPERATOR = "!operator"
_UNKNOWN = "!unknown"
_SHARED = ""

_SCHEMA = """
CREATE TABLE IF NOT EXISTS s1_descriptors (
    principal TEXT NOT NULL DEFAULT '',
    infohash TEXT NOT NULL,
    fixture_id TEXT NOT NULL,
    descriptor_json TEXT NOT NULL,
    PRIMARY KEY (principal, infohash)
);
CREATE TABLE IF NOT EXISTS s1_queue (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS s1_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    principal TEXT NOT NULL,
    scope TEXT,
    request_id TEXT NOT NULL,
    action TEXT NOT NULL,
    task_id TEXT,
    outcome TEXT NOT NULL,
    reason TEXT,
    event_id TEXT
);
CREATE TABLE IF NOT EXISTS s1_retired (
    task_id TEXT NOT NULL PRIMARY KEY,
    result_id TEXT,
    retired_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS s1_queue_on_admit
AFTER INSERT ON tasks BEGIN
    INSERT OR IGNORE INTO s1_queue (task_id) VALUES (NEW.task_id);
END;
"""


def _invalid(reason: str, message: str = "") -> Refusal:
    return Refusal("INVALID_REQUEST", reason, message)


def _request_id(value) -> str:
    return validate_id(value, "request_id") if value is not None \
        else f"req-{uuid.uuid4().hex}"


def _check_limit(limit) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int) \
            or not 1 <= limit <= 100:
        raise _invalid("bad_limit", "limit must be an integer in 1..100.")
    return limit


def _bindable_cursor(value) -> bool:
    """A string SQLite can bind: lone surrogates cannot (review S1-5).

    In-process callers can pass ``"\\ud800"`` and invalid-UTF-8 CLI argv
    arrives surrogateescaped; either would raise a raw
    ``UnicodeEncodeError`` on binding, before the ``bad_cursor`` audit.
    Rejecting them here makes them that one audited refusal instead.
    """
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


class LocalService:
    """One local store, synthetic fixtures, fake or refusing engine.

    ``root`` is a dedicated directory (created 0700; an existing one must
    already be private and not a symlink), which also keeps the S0 kernel's
    parent chmod away from shared directories (M5, in part).
    """

    def __init__(self, root, vantages=(), descriptors=(), clock=None,
                 engine: str = "refusing", on_execute=None, engine_obj=None,
                 max_active_tasks: int = 32, observation_ttl_seconds: int = 600):
        if engine_obj is not None:
            # A caller-supplied engine object (same execute(task) interface
            # as the fake/refusing engines).  The only named form is
            # 'libtorrent'; the object is bound to this service below,
            # exactly as the fake engine is.
            if engine not in ("refusing", "libtorrent"):
                raise _invalid("bad_engine",
                               "engine_obj requires engine='libtorrent'.")
            self._engine_name = "libtorrent"
        elif engine not in ("refusing", "fake"):
            raise _invalid("bad_engine", "engine must be 'refusing' or 'fake'.")
        else:
            self._engine_name = engine
        raw_clock = clock or (lambda: datetime.now(timezone.utc))

        def bounded_clock():
            now = raw_clock()
            if not isinstance(now, datetime) or now.tzinfo is None:
                raise _invalid("clock_not_aware",
                               "The clock must return an aware datetime.")
            now = now.astimezone(timezone.utc)
            if not _CLOCK_MIN <= now <= _CLOCK_MAX:
                raise _invalid("timestamp_out_of_range",
                               "The clock is outside 1970-01-01..2100-01-01 UTC; "
                               "refusing rather than stamping history a later "
                               "start would quarantine.")
            return now

        self._clock = bounded_clock
        self._clock()  # a wildly wrong clock fails here, before any store
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._inflight = 0  # dispatches between S1 peek and kernel commit
        self._closed = False
        self._torn_down = False
        validated = [validate_vantage(record) for record in vantages]
        self._vantages = {v["vantage_id"]: v for v in validated}

        root = Path(root)
        if root.is_symlink():
            raise _invalid("root_is_symlink")
        if root.exists():
            if not root.is_dir() or root.stat().st_mode & 0o077:
                raise _invalid("root_not_private",
                               "root must be a dedicated private directory (0700).")
        else:
            root.mkdir(parents=True, mode=0o700)
            os.chmod(root, 0o700)
        self._db_path = root / "btse.sqlite3"
        if self._db_path.is_symlink():
            raise _invalid("store_is_symlink")
        self._preflight_store_text()

        fake = FakeEngine(on_execute=on_execute) if engine == "fake" else None
        if engine_obj is not None:
            kernel_engine = engine_obj
        elif fake is not None:
            kernel_engine = fake
        else:
            kernel_engine = RefusingEngine()
        self._kernel = Kernel(
            self._db_path, vantages=validated, clock=self._clock,
            engine=kernel_engine,
            max_active_tasks=max_active_tasks,
            observation_ttl_seconds=observation_ttl_seconds)
        try:
            self._db = sqlite3.connect(str(self._db_path), isolation_level=None,
                                       check_same_thread=False)
            self._db.row_factory = sqlite3.Row
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.executescript(_SCHEMA)
            self._migrate_store()
            self._validate_stored_descriptors()
            # Tasks admitted before S1 first opened this store get sequences
            # in deterministic (created_at, task_id) order; within one
            # second that may not be their original admission order.
            self._db.execute(
                "INSERT OR IGNORE INTO s1_queue (task_id)"
                " SELECT task_id FROM tasks ORDER BY created_at, task_id")
            for descriptor in descriptors:
                self._store_descriptor(validate_descriptor(descriptor))
        except sqlite3.DatabaseError as exc:
            if getattr(self, "_db", None) is not None:
                self._db.close()
            self._kernel.close()
            raise _invalid("store_unreadable",
                           "The store schema is not usable; operator repair "
                           "is required. Nothing was deleted.") from exc
        except BaseException:
            if getattr(self, "_db", None) is not None:
                self._db.close()
            self._kernel.close()
            raise
        if fake is not None:
            fake.bind(self)
        if engine_obj is not None and hasattr(engine_obj, "bind"):
            engine_obj.bind(self)

    # -- store preflight / plumbing ----------------------------------------

    def _preflight_store_text(self) -> None:
        """Invalid-UTF-8 TEXT becomes a clean refusal, not a raw sqlite error.

        S0 cannot be modified to take a bytes ``text_factory``, and its
        recovery fetches ``tasks`` before S1 could quarantine anything, so
        this layer can only detect and refuse -- it does not recover or
        delete a corrupt store.  That limit is stated, not papered over.
        Every table in the store is fetched (review S1-3: ``tasks`` alone
        left torn ``s1_*`` text to explode later); at L0 store sizes the
        full scan on open is acceptable and is a named cost, not hidden.
        """
        if not self._db_path.exists() or self._db_path.stat().st_size == 0:
            return
        try:
            probe = sqlite3.connect(self._db_path.resolve().as_uri() + "?mode=ro", uri=True)
            try:
                tables = [row[0] for row in probe.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'")]
                for table in tables:
                    quoted = '"' + str(table).replace('"', '""') + '"'
                    for _row in probe.execute(f"SELECT * FROM {quoted}"):
                        pass  # decoding happens on fetch; keep no copy
            finally:
                probe.close()
        except sqlite3.OperationalError as exc:
            if "utf" in str(exc).lower() or "decode" in str(exc).lower():
                raise _invalid("store_text_not_utf8",
                               "The store holds invalid-UTF-8 text; operator "
                               "repair is required. Nothing was deleted.") from exc
            raise _invalid("store_unreadable",
                           "The store is not a readable SQLite database.") from exc
        except sqlite3.DatabaseError as exc:
            raise _invalid("store_unreadable",
                           "The store is not a readable SQLite database.") from exc

    def _migrate_store(self) -> None:
        """Pre-fix stores: per-principal descriptors, audit event IDs.

        Old descriptors were one global registry; they become
        operator-installed shared rows, which is what they effectively
        were -- a store that held private fixtures under the old schema
        does not retroactively gain privacy for them.  Old operator audit
        rows move to the unholdable sentinel.  Audit event IDs are random,
        so pagination cursors carry no global row count.
        """
        columns = [row[1] for row in
                   self._db.execute("PRAGMA table_info(s1_descriptors)")]
        if "principal" not in columns:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "CREATE TABLE s1_descriptors_migrated ("
                    " principal TEXT NOT NULL DEFAULT '',"
                    " infohash TEXT NOT NULL, fixture_id TEXT NOT NULL,"
                    " descriptor_json TEXT NOT NULL,"
                    " PRIMARY KEY (principal, infohash))")
                self._db.execute(
                    "INSERT INTO s1_descriptors_migrated"
                    " (principal, infohash, fixture_id, descriptor_json)"
                    " SELECT '', infohash, fixture_id, descriptor_json"
                    " FROM s1_descriptors")
                self._db.execute("DROP TABLE s1_descriptors")
                self._db.execute(
                    "ALTER TABLE s1_descriptors_migrated"
                    " RENAME TO s1_descriptors")
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        columns = [row[1] for row in
                   self._db.execute("PRAGMA table_info(s1_audit)")]
        if "event_id" not in columns:
            self._db.execute("ALTER TABLE s1_audit ADD COLUMN event_id TEXT")
        self._db.execute(
            "UPDATE s1_audit SET principal = ? WHERE principal = 'operator'"
            " AND action IN ('run_next', 'retire')", (_OPERATOR,))
        for row in self._db.execute(
                "SELECT id FROM s1_audit WHERE event_id IS NULL"
                " OR event_id = ''").fetchall():
            self._db.execute("UPDATE s1_audit SET event_id = ? WHERE id = ?",
                             (uuid.uuid4().hex, row[0]))
        self._db.execute("CREATE UNIQUE INDEX IF NOT EXISTS"
                         " s1_audit_event_id ON s1_audit (event_id)")

    @staticmethod
    def _stored_descriptor(text) -> dict:
        try:
            # RecursionError: pathologically deep torn JSON (admission is
            # byte- and depth-bounded, so only manual corruption reaches it).
            return validate_descriptor(json.loads(text))
        except (Refusal, ValueError, TypeError, RecursionError) as exc:
            raise _invalid("store_descriptor_invalid",
                           "A stored synthetic descriptor is torn or "
                           "invalid; operator repair is required. Nothing "
                           "was deleted.") from exc

    def _validate_stored_descriptors(self) -> None:
        """Torn descriptor JSON refuses cleanly at open, not raw at use."""
        for row in self._db.execute(
                "SELECT principal, infohash, fixture_id, descriptor_json"
                " FROM s1_descriptors"):
            descriptor = self._stored_descriptor(row["descriptor_json"])
            if descriptor_infohash(descriptor) != row["infohash"] \
                    or descriptor["fixture_id"] != row["fixture_id"] \
                    or not isinstance(row["principal"], str):
                raise _invalid("store_descriptor_invalid",
                               "A stored synthetic descriptor does not match "
                               "its row; operator repair is required. "
                               "Nothing was deleted.")
            if row["principal"] != _SHARED:
                try:
                    validate_id(row["principal"], "principal")
                except Refusal as exc:
                    raise _invalid("store_descriptor_invalid",
                                   "A stored descriptor names no valid "
                                   "principal.") from exc

    def _check_open(self) -> None:
        if self._closed:
            raise _invalid("service_closed", "This service is closed.")

    def close(self) -> None:
        """Refuse new work at once, then drain in-flight dispatches.

        A dispatch already inside the kernel finishes and commits
        normally; connections close only once none is in flight, so
        nothing is ever closed under a running engine call.  Concurrent
        closers all wait for the same drain; teardown happens once.
        """
        with self._cond:
            self._closed = True
            while self._inflight > 0:
                self._cond.wait()
            if not self._torn_down:
                self._torn_down = True
                self._db.close()
                self._kernel.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _audit(self, principal_id, scope, request_id, action, task_id,
               outcome, reason=None) -> None:
        # No service-derived infohash, magnet, descriptor, display name, or
        # idempotency key reaches this table; task_id is a hash, reasons are
        # codes.  Caller-chosen principal/request IDs are stored as
        # supplied, so callers must not encode sensitive material in IDs.
        self._db.execute(
            "INSERT INTO s1_audit (at, principal, scope, request_id, action,"
            " task_id, outcome, reason, event_id)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (format_timestamp(self._clock()), principal_id, scope, request_id,
             action, task_id, outcome, reason, uuid.uuid4().hex))

    @staticmethod
    def _principal(principal) -> Principal:
        if not isinstance(principal, Principal):
            raise _invalid("bad_principal", "An in-process Principal is required.")
        return principal

    def _begin(self, principal, request_id, action):
        """Open/principal/request-ID checks, with refusals audited (S1-2).

        A bad principal is audited under an unholdable sentinel and a bad
        request ID under a generated one; the offending caller value itself
        is never stored.
        """
        self._check_open()
        try:
            principal = self._principal(principal)
        except Refusal as refusal:
            self._audit(_UNKNOWN, None, _request_id(None), action, None,
                        refusal.code, refusal.reason)
            raise
        try:
            rid = _request_id(request_id)
        except Refusal as refusal:
            self._audit(principal.principal_id, None, _request_id(None),
                        action, None, refusal.code, refusal.reason)
            raise
        return principal, rid

    def _require_scope(self, principal, scope, request_id, action, task_id=None):
        if scope not in principal.scopes:
            refusal = Refusal("SCOPE_DENIED", f"{scope}_scope_required",
                              f"Principal {principal.principal_id} does not "
                              f"hold the {scope} scope.")
            self._audit(principal.principal_id, scope, request_id, action,
                        task_id, refusal.code, refusal.reason)
            raise refusal

    def _descriptor_for(self, infohash: str, principal_id: str = _SHARED):
        """Own descriptor first, then operator-shared; never another's.

        Takes the lock itself: the engine calls this back while
        ``run_next`` is *not* holding it (Stage A lock redesign), and
        locked callers re-enter the RLock unchanged.
        """
        with self._lock:
            row = self._db.execute(
                "SELECT descriptor_json FROM s1_descriptors WHERE infohash = ?"
                " AND principal IN (?, ?) ORDER BY principal = ? DESC LIMIT 1",
                (infohash, principal_id, _SHARED, principal_id)).fetchone()
            return self._stored_descriptor(row["descriptor_json"]) if row else None

    def _vantage_budgets(self, vantage_id: str) -> dict:
        with self._lock:
            vantage = self._vantages.get(vantage_id)
            return dict(vantage["budgets"]) if vantage else {}

    def _store_descriptor(self, descriptor: dict,
                          principal_id: str = _SHARED) -> str:
        """Register under one principal (or shared), revealing no other.

        A fixture_id conflict is judged only against that principal's rows
        and the operator-shared ones, so another principal's fixture IDs
        neither block nor are revealed by this registration (review S1-4).
        """
        infohash = descriptor_infohash(descriptor)
        existing = self._db.execute(
            "SELECT principal, infohash, descriptor_json FROM s1_descriptors"
            " WHERE principal IN (?, ?)"
            " AND (infohash = ? OR fixture_id = ?)",
            (principal_id, _SHARED, infohash,
             descriptor["fixture_id"])).fetchall()
        for row in existing:  # an exact own/shared row already covers it
            if row["infohash"] == infohash \
                    and self._stored_descriptor(row["descriptor_json"]) == descriptor:
                return infohash
        if existing:
            raise Refusal("CONFLICT", "fixture_id_reused",
                          "This fixture_id already names a different "
                          "synthetic descriptor.")
        self._db.execute(
            "INSERT INTO s1_descriptors"
            " (principal, infohash, fixture_id, descriptor_json)"
            " VALUES (?, ?, ?, ?)",
            (principal_id, infohash, descriptor["fixture_id"],
             canonical_json(descriptor)))
        return infohash

    # -- admission -----------------------------------------------------------

    def admit_bytes(self, principal, data, request_id=None) -> dict:
        """One byte-bounded JSON value: a bare S0 request, or an S1 envelope
        ``{schema, request, descriptor?, request_id?}``.  Malformed input is
        audited (without its content) and refused with a stable code."""
        with self._lock:
            principal, rid = self._begin(principal, request_id, "admit")
            try:
                value = parse_json_bytes(data, MAX_INPUT_BYTES)
                if value.get("schema") == ADMIT_SCHEMA:
                    unknown = set(value) - {"schema", "request", "descriptor",
                                            "request_id"}
                    if unknown:
                        raise Refusal("UNKNOWN_FIELD", "unknown_field",
                                      "envelope has unknown field(s): "
                                      f"{', '.join(sorted(map(str, unknown)))}.")
                    if "request" not in value:
                        raise _invalid("missing_field", "envelope needs a request.")
                    if request_id is None and value.get("request_id") is not None:
                        rid = _request_id(value["request_id"])
                    return self._admit(principal, value["request"],
                                       value.get("descriptor"), rid)
                return self._admit(principal, value, None, rid)
            except Refusal as refusal:
                if not getattr(refusal, "_s1_audited", False):
                    self._audit(principal.principal_id, None, rid, "admit",
                                None, refusal.code, refusal.reason)
                raise

    def admit(self, principal, request, descriptor=None, request_id=None) -> dict:
        with self._lock:
            principal, rid = self._begin(principal, request_id, "admit")
            try:
                # The dict path takes the same encoded bound as the byte path.
                if not isinstance(request, dict):
                    raise _invalid("wrong_type", "request must be an object.")
                envelope = {"request": request, "descriptor": descriptor}
                validate_json_tree(envelope)  # depth/cycles/surrogates, iterative
                try:
                    size = len(canonical_json(envelope).encode("utf-8"))
                except (TypeError, ValueError, RecursionError) as exc:
                    raise _invalid("not_json") from exc
                if size > MAX_INPUT_BYTES:
                    raise Refusal("REQUEST_TOO_LARGE", "input_bytes")
                return self._admit(principal, request, descriptor, rid)
            except Refusal as refusal:
                if not getattr(refusal, "_s1_audited", False):
                    self._audit(principal.principal_id, None, rid, "admit",
                                None, refusal.code, refusal.reason)
                raise

    def _admit(self, principal, request, descriptor, rid) -> dict:
        normalised, _discarded = validate_request(request)
        intent = normalised["intent"]
        try:
            self._require_scope(principal, intent, rid, "admit")
        except Refusal as refusal:
            refusal._s1_audited = True
            raise
        # Synthetic only: a supplied descriptor must derive exactly this
        # infohash; otherwise the infohash must already be registered.
        if descriptor is not None:
            checked = validate_descriptor(descriptor)
            if descriptor_infohash(checked) != normalised["infohash"]:
                raise _invalid("descriptor_infohash_mismatch",
                               "The descriptor does not derive the request "
                               "infohash; nothing was admitted.")
            # Stored before admission: a crash here leaves a harmless orphan
            # descriptor, never a task whose fixture is unknown.
            self._store_descriptor(checked, principal.principal_id)
        elif self._descriptor_for(normalised["infohash"],
                                  principal.principal_id) is None:
            raise Refusal("POLICY_BLOCKED", "synthetic_fixture_required",
                          "S1 admits generated synthetic fixtures only; "
                          "register a descriptor or supply one whose derived "
                          "infohash matches. No real infohash is accepted.")
        # An acquisition basis owned by someone else reads as absent --
        # literally: substitute a guaranteed-absent ID and let retirement
        # and the kernel answer in their own order (review S1-4).  Raising
        # observation_absent here was an oracle, because a truly absent ID
        # first met vantage/replay/retired refusals.  The kernel can never
        # admit the substitute: a named observation must exist and verify.
        basis_substitute = None
        observation_id = normalised.get("observation_id")
        if observation_id is not None:
            owners = [row["principal"] for row in self._db.execute(
                "SELECT principal FROM tasks WHERE result_id = ?",
                (observation_id,))]
            if owners and principal.principal_id not in owners:
                while basis_substitute is None:
                    candidate = f"s1-absent-{uuid.uuid4().hex}"
                    if self._db.execute(
                            "SELECT 1 FROM tasks WHERE result_id = ?"
                            " OR instr(spec_json, ?) > 0",
                            (candidate, candidate)).fetchone() is None:
                        basis_substitute = candidate
        # Per-principal idempotency namespace: the same caller key under two
        # principals is two tasks, with no key-existence oracle.
        namespaced = hashlib.sha256(
            f"btse-s1-idempotency/v1\0{principal.principal_id}\0"
            f"{normalised['idempotency_key']}".encode("utf-8")).hexdigest()
        vantage_id = normalised["vantage_id"]
        if vantage_id is None and len(self._vantages) == 1:
            vantage_id = next(iter(self._vantages))
        if vantage_id is not None:
            task_id = task_identity(intent, normalised["infohash"], vantage_id,
                                    namespaced)
            if self._db.execute("SELECT 1 FROM s1_retired WHERE task_id = ?",
                                (task_id,)).fetchone():
                raise Refusal("CONFLICT", "task_retired",
                              "This task was retired; its identity and result "
                              "ID are not recreated. Use a new idempotency key.")
        kernel_request = {**request, "idempotency_key": namespaced}
        if basis_substitute is not None:
            kernel_request["observation_id"] = basis_substitute
        try:
            result = self._kernel.admit(principal, kernel_request,
                                        request_id=rid)
        except Refusal as refusal:
            if refusal.code == "CAPACITY_EXCEEDED":
                # The kernel message states the exact global active count;
                # a principal learns only that shared capacity is full.
                raise Refusal(refusal.code, refusal.reason,
                              "Shared active capacity is full; terminal "
                              "tombstones do not count against it.") from None
            raise
        task = result["task"]
        # Own-principal position among current own tasks, never the global
        # sequence (which counted other principals' admissions).
        sequence = self._db.execute(
            "SELECT COUNT(*) AS own FROM s1_queue q JOIN tasks t"
            " ON t.task_id = q.task_id WHERE t.principal = ?"
            " AND q.sequence <= (SELECT sequence FROM s1_queue"
            "                    WHERE task_id = ?)",
            (principal.principal_id, task["task_id"])).fetchone()
        self._audit(principal.principal_id, intent, rid, "admit", task["task_id"],
                    "idempotent" if result["idempotent"] else "QUEUED")
        # Magnet hint names are caller-controlled (review L1): bounded,
        # sanitised, and never audited.  Values were already discarded by S0.
        hints = result["discarded_magnet_hints"]
        safe = sorted({name if _HINT_NAME.match(name) else "invalid_name"
                       for name in hints})[:16]
        return {"task": task, "idempotent": result["idempotent"],
                "queue_sequence": sequence["own"] if sequence and sequence["own"]
                else None,
                "discarded_magnet_hints": safe,
                "discarded_magnet_hints_truncated": len(hints) > 16}

    # -- own-task reads, cancel, queue, audit --------------------------------

    def _own_row(self, principal, task_id):
        if not isinstance(task_id, str) or not _TASK_ID.match(task_id):
            raise _invalid("bad_task_id", "task_id is 64 lowercase hex.")
        row = self._db.execute("SELECT * FROM tasks WHERE task_id = ?",
                               (task_id,)).fetchone()
        if row is None or row["principal"] != principal.principal_id:
            # Cross-principal and absent are the same answer: no oracle for
            # another principal's tasks or infohashes.
            raise Refusal("NOT_FOUND", "task_not_found",
                          "No task under that identifier.")
        return row

    def read(self, principal, task_id, request_id=None) -> dict:
        with self._lock:
            principal, rid = self._begin(principal, request_id, "read")
            self._require_scope(principal, "read", rid, "read",
                                task_id if isinstance(task_id, str)
                                and _TASK_ID.match(task_id) else None)
            try:
                self._own_row(principal, task_id)
                task = self._kernel.get_task(principal, task_id, request_id=rid)
            except Refusal as refusal:
                self._audit(principal.principal_id, "read", rid, "read",
                            task_id if isinstance(task_id, str)
                            and _TASK_ID.match(task_id) else None,
                            refusal.code, refusal.reason)
                raise
            self._audit(principal.principal_id, "read", rid, "read", task_id, "ok")
            return task

    def cancel(self, principal, task_id, request_id=None) -> dict:
        with self._lock:
            principal, rid = self._begin(principal, request_id, "cancel")
            self._require_scope(principal, "cancel", rid, "cancel",
                                task_id if isinstance(task_id, str)
                                and _TASK_ID.match(task_id) else None)
            try:
                self._own_row(principal, task_id)
                task = self._kernel.cancel(principal, task_id, request_id=rid)
            except Refusal as refusal:
                self._audit(principal.principal_id, "cancel", rid, "cancel",
                            task_id if isinstance(task_id, str)
                            and _TASK_ID.match(task_id) else None,
                            refusal.code, refusal.reason)
                raise
            self._audit(principal.principal_id, "cancel", rid, "cancel",
                        task_id, task["state"])
            return task

    def queue(self, principal, limit: int = 100, request_id=None,
              after=None) -> list[dict]:
        """Own tasks in FIFO order, one bounded page; no infohash/result.

        ``after`` is the last ``task_id`` of the previous page (review
        S1-1: without a cursor, 100 tombstones hid every later task).  A
        cursor that is absent, malformed, retired, or another principal's
        is one ``bad_cursor`` answer; restart from the first page then.
        ``sequence`` is the own-principal position among current own tasks,
        never a global row number.
        """
        with self._lock:
            principal, rid = self._begin(principal, request_id, "queue")
            self._require_scope(principal, "read", rid, "queue")
            try:
                limit = _check_limit(limit)
                floor = 0
                if after is not None:
                    row = self._db.execute(
                        "SELECT q.sequence FROM s1_queue q JOIN tasks t"
                        " ON t.task_id = q.task_id"
                        " WHERE q.task_id = ? AND t.principal = ?",
                        (after, principal.principal_id)).fetchone() \
                        if _bindable_cursor(after) else None
                    if row is None:
                        raise _invalid("bad_cursor",
                                       "after must name a current own task.")
                    floor = row["sequence"]
            except Refusal as refusal:
                self._audit(principal.principal_id, "read", rid, "queue",
                            None, refusal.code, refusal.reason)
                raise
            rows = self._db.execute(
                "SELECT sequence, task_id, intent, state, cancel_intent,"
                " dispatching, created_at, cause, result_id FROM ("
                " SELECT ROW_NUMBER() OVER (ORDER BY q.sequence) AS sequence,"
                " q.sequence AS fifo, t.task_id, t.intent, t.state,"
                " t.cancel_intent, t.dispatching, t.created_at, t.cause,"
                " t.result_id FROM s1_queue q JOIN tasks t"
                " ON t.task_id = q.task_id WHERE t.principal = ?)"
                " WHERE fifo > ? ORDER BY fifo LIMIT ?",
                (principal.principal_id, floor, limit)).fetchall()
            self._audit(principal.principal_id, "read", rid, "queue", None, "ok")
            return [{**dict(row), "cancel_intent": bool(row["cancel_intent"]),
                     "dispatching": bool(row["dispatching"])} for row in rows]

    def audit(self, principal, limit: int = 100, request_id=None,
              after=None) -> list[dict]:
        """This principal's S1 events only, oldest first, one bounded page.

        ``after`` is the last ``event_id`` of the previous page; event IDs
        are random, so a cursor carries no global event count.  A
        successful audit read is not itself audited (it would append to
        the surface being paged); denials and bad arguments are.
        """
        with self._lock:
            principal, rid = self._begin(principal, request_id, "audit")
            self._require_scope(principal, "read", rid, "audit")
            try:
                limit = _check_limit(limit)
                floor = 0
                if after is not None:
                    row = self._db.execute(
                        "SELECT id FROM s1_audit"
                        " WHERE event_id = ? AND principal = ?",
                        (after, principal.principal_id)).fetchone() \
                        if _bindable_cursor(after) else None
                    if row is None:
                        raise _invalid("bad_cursor",
                                       "after must name an own audit event.")
                    floor = row["id"]
            except Refusal as refusal:
                self._audit(principal.principal_id, "read", rid, "audit",
                            None, refusal.code, refusal.reason)
                raise
            rows = self._db.execute(
                "SELECT event_id, at, principal, scope, request_id, action,"
                " task_id, outcome, reason FROM s1_audit"
                " WHERE principal = ? AND id > ? ORDER BY id LIMIT ?",
                (principal.principal_id, floor, limit)).fetchall()
            return [dict(row) for row in rows]

    # -- operator worker / retention (never principal operations) ------------

    def run_next(self):
        """Run the earliest QUEUED task, strictly FIFO, or return None.

        A blocked head (policy, concurrency, refusing engine) refuses here
        and stays queued; later tasks are not silently reordered around it.

        Lock shape (Stage A redesign): the S1 lock is held only to peek
        the FIFO head and register the dispatch as in-flight, and again
        briefly to write the operator audit row.  ``kernel.run_once``
        runs *unlocked* -- the kernel already persists the claim
        (QUEUED -> RUNNING) before the engine call and re-locks per
        transition, so another thread's admit / read / cancel / queue
        proceed while an engine call is in flight, a cancel recorded
        mid-flight wins at completion, and a second dispatch of the same
        head loses the claim race inside the kernel
        (``INVALID_TRANSITION``) instead of double-dispatching.  The
        engine's callbacks (``_descriptor_for`` / ``_vantage_budgets``)
        take the lock themselves.  ``close()`` drains in-flight
        dispatches before closing any connection.
        """
        rid = _request_id(None)
        with self._lock:
            self._check_open()
            row = self._db.execute(
                "SELECT t.task_id FROM s1_queue q JOIN tasks t"
                " ON t.task_id = q.task_id WHERE t.state = 'QUEUED'"
                " ORDER BY q.sequence LIMIT 1").fetchone()
            if row is None:
                self._audit(_OPERATOR, None, rid, "run_next", None, "empty")
                return None
            task_id = row["task_id"]
            self._inflight += 1
        try:
            try:
                task = self._kernel.run_once(task_id)
            except Refusal as refusal:
                with self._lock:
                    self._audit(_OPERATOR, None, rid, "run_next", task_id,
                                refusal.code, refusal.reason)
                raise
            except Exception as exc:  # kernel has marked the task UNKNOWN
                with self._lock:
                    self._audit(_OPERATOR, None, rid, "run_next", task_id,
                                "UNKNOWN", type(exc).__name__.lower()[:64])
                raise
            with self._lock:
                self._audit(_OPERATOR, None, rid, "run_next", task_id,
                            task["state"])
            return task
        finally:
            with self._cond:
                self._inflight -= 1
                self._cond.notify_all()

    def retire_tombstones(self, task_ids, *, consumer_acknowledged: bool) -> int:
        """Explicit acknowledged eviction, then a retired-task ledger entry.

        Crash window, honestly: the kernel delete and the ledger insert are
        separate connections, so a crash between them loses the ledger row
        (the task is gone and could be recreated).  Closing that needs a
        kernel-side transaction seam; it is a named residual, NOT_RUN.
        """
        rid = _request_id(None)
        with self._lock:
            self._check_open()
            try:
                if not isinstance(consumer_acknowledged, bool):
                    raise _invalid("bad_ack",
                                   "consumer_acknowledged is a boolean.")
                # Types before set(): an unhashable ID is a refusal, not raw.
                if not isinstance(task_ids, (list, tuple)) \
                        or not 1 <= len(task_ids) <= 100 \
                        or any(not isinstance(t, str) or not _TASK_ID.match(t)
                               for t in task_ids) \
                        or len(set(task_ids)) != len(task_ids):
                    raise _invalid("bad_task_ids",
                                   "task_ids are 1..100 unique identifiers.")
            except Refusal as refusal:
                self._audit(_OPERATOR, None, rid, "retire", None,
                            refusal.code, refusal.reason)
                raise
            before = {}
            for task_id in task_ids:
                row = self._db.execute(
                    "SELECT state, result_id FROM tasks WHERE task_id = ?",
                    (task_id,)).fetchone()
                if row is not None:
                    before[task_id] = row["result_id"]
            try:
                retired = self._kernel.retire_tombstones(
                    list(task_ids), consumer_acknowledged=consumer_acknowledged)
            except Refusal as refusal:
                self._audit(_OPERATOR, None, rid, "retire", None,
                            refusal.code, refusal.reason)
                raise
            now = format_timestamp(self._clock())
            for task_id in task_ids:
                self._db.execute(
                    "INSERT OR IGNORE INTO s1_retired (task_id, result_id,"
                    " retired_at) VALUES (?, ?, ?)",
                    (task_id, before.get(task_id), now))
                self._audit(_OPERATOR, None, rid, "retire", task_id, "retired")
            return retired

    def retention_stats(self) -> dict:
        with self._lock:
            self._check_open()
            stats = self._kernel.retention_stats()
            stats["retired"] = self._db.execute(
                "SELECT COUNT(*) FROM s1_retired").fetchone()[0]
            stats["descriptors"] = self._db.execute(
                "SELECT COUNT(*) FROM s1_descriptors").fetchone()[0]
            return stats

    def capabilities(self) -> dict:
        with self._lock:
            self._check_open()
        return {
            "schema": "btse-s1-capabilities/v1", "tier": "L0",
            "local_only": True, "network": False, "transport": None,
            "credentials": None, "authentication": None,
            "engine": self._engine_name, "synthetic_fixtures_only": True,
            "scopes": ["observe", "acquire", "read", "cancel"],
            "ownership": "own tasks only; cross-principal reads as absent; "
                         "shared capacity fullness is visible, counts are not",
            "pagination": "queue after=task_id, audit after=event_id",
            "queue": "strict FIFO by admission sequence",
            "max_input_bytes": MAX_INPUT_BYTES,
            "not_run": ["transport", "credentials", "real engine",
                        "live traffic", "vantage enforcement", "staging",
                        "native", "acceptance"],
        }
