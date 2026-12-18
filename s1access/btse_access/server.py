"""btse-access/v1: the S1 library over a local Unix domain socket.

Function over form, deliberately:

- Transport is a Unix domain socket only -- file mode 0600 in a 0700
  directory, same machine, owner only.  No TCP, no HTTP, nothing else
  network-shaped exists in this layer.
- The wire is not a weaker path around the library: every operation
  resolves the presented token to the same ``Principal`` the in-process
  library would check, and calls the same ``LocalService`` methods, so
  validation, refusal codes, ownership, and audit are identical.
- Auth failures and operator denials are written to the access audit
  (``<root>/access-audit.jsonl``) -- the library's own audit only sees
  calls that reached it with a principal.  Secrets never appear there.
- No traceback ever reaches the wire: refusals travel as
  code/reason/message/unblock; anything unexpected becomes INTERNAL
  with the detail kept in the server's stderr log.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

from btse_s1._s0 import format_timestamp

from ._s1 import LocalService, Principal, Refusal, parse_json_bytes
from . import tokens as token_layer
from .errors import AccessRefusal, unblock_for
from .framing import MAX_FRAME_BYTES, read_frame, write_frame

SCHEMA = "btse-access/v1"
_ENVELOPE_FIELDS = {"op", "request_id", "auth", "params"}
_PRINCIPAL_OPS = {"capabilities", "admit", "read", "queue", "cancel", "audit"}
_OPERATOR_OPS = {"run_next", "retire", "retention"}
_ALL_OPS = _PRINCIPAL_OPS | _OPERATOR_OPS | {"health"}
_PARAMS = {
    "health": set(),
    "capabilities": set(),
    "admit": {"request", "descriptor"},
    "read": {"task_id"},
    "queue": {"limit", "after"},
    "cancel": {"task_id"},
    "audit": {"limit", "after"},
    "run_next": set(),
    "retire": {"task_ids", "consumer_acknowledged"},
    "retention": set(),
}
_EVIDENCE_LEVELS = {
    "POLICY_BLOCKED": "No admitted vantage permitted the probe; nothing "
                      "was contacted. Not an observation of the swarm.",
    "TIMEOUT_UNKNOWN": "The probe window ended without a verdict; the "
                       "true state is unknown, never retried automatically.",
    "EMPTY_SAMPLE": "The DHT answered and returned no peers. This is a "
                    "sample from one vantage at one instant; it is NOT "
                    "evidence of global absence.",
    "PEERS_SEEN": "Peer endpoints were returned by the DHT; none were "
                  "contacted, so nothing is known about their payload.",
    "METADATA_VERIFIED": "The info dictionary was fetched and its SHA-1 "
                         "equals the requested infohash.",
}


class AccessServer:
    def __init__(self, root, socket_path, tokens_dir, vantages,
                 descriptors=(), engine: str = "fake", clock=None,
                 engine_obj=None):
        self._root = Path(root)
        self._socket_path = Path(socket_path)
        self._tokens_dir = Path(tokens_dir)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._service = LocalService(
            self._root, vantages=list(vantages),
            descriptors=list(descriptors), clock=self._clock, engine=engine,
            engine_obj=engine_obj)
        self._engine = "libtorrent" if engine_obj is not None else engine
        self._sock: socket.socket | None = None
        self._stopping = threading.Event()
        self._audit_lock = threading.Lock()

    # -- lifecycle ------------------------------------------------------

    def start(self) -> None:
        parent = self._socket_path.parent
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(parent, 0o700)
        if self._socket_path.exists() or self._socket_path.is_symlink():
            if not self._socket_path.is_socket():
                raise AccessRefusal(
                    "INVALID_REQUEST", "socket_path_occupied",
                    "The socket path exists and is not a socket.")
            self._socket_path.unlink()  # stale socket from a dead server
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(str(self._socket_path))
        os.chmod(self._socket_path, 0o600)
        sock.listen(16)
        sock.settimeout(0.25)
        self._sock = sock

    def serve_forever(self) -> None:
        self.start()
        try:
            while not self._stopping.is_set():
                try:
                    conn, _ = self._sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break  # listener closed by close() from another thread
                threading.Thread(target=self._handle, args=(conn,),
                                 daemon=True).start()
        finally:
            self.close()

    def close(self) -> None:
        self._stopping.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
            # Only the first closer unlinks: a successor server may
            # already have bound the same path.
            try:
                self._socket_path.unlink()
            except OSError:
                pass
        self._service.close()

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.close()

    # -- connection handling ---------------------------------------------

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            while not self._stopping.is_set():
                try:
                    payload = read_frame(conn)
                except AccessRefusal as refusal:
                    self._send(conn, None, refusal)
                    return
                except (ConnectionError, OSError):
                    return
                if payload is None:
                    return
                request_id, result, refusal = self._dispatch(payload)
                if refusal is not None:
                    self._send(conn, request_id, refusal)
                else:
                    self._send(conn, request_id, None, result)

    def _send(self, conn, request_id, refusal, result=None) -> None:
        if refusal is not None:
            body = {"ok": False, "request_id": request_id,
                    "error": {"code": refusal.code,
                              "reason": refusal.reason,
                              "message": refusal.message,
                              "unblock": unblock_for(refusal.code)}}
        else:
            body = {"ok": True, "request_id": request_id, "result": result}
        try:
            write_frame(conn, json.dumps(body).encode("utf-8"))
        except (ConnectionError, OSError, AccessRefusal):
            pass  # the peer is gone or the answer cannot be framed

    # -- dispatch ---------------------------------------------------------

    def _dispatch(self, payload: bytes):
        """Returns (request_id, result, refusal)."""
        try:
            envelope = parse_json_bytes(payload, limit=MAX_FRAME_BYTES)
        except Refusal as refusal:
            return None, None, refusal
        if not isinstance(envelope, dict):
            return None, None, AccessRefusal(
                "INVALID_REQUEST", "envelope_not_object",
                "The request frame must be one JSON object.")
        request_id = envelope.get("request_id")
        if request_id is not None and (
                not isinstance(request_id, str) or len(request_id) > 64):
            return None, None, AccessRefusal(
                "INVALID_REQUEST", "bad_request_id",
                "request_id is a string of at most 64 characters.")
        unknown = set(envelope) - _ENVELOPE_FIELDS
        if unknown:
            return request_id, None, AccessRefusal(
                "UNKNOWN_FIELD", "unknown_envelope_field",
                f"Unknown envelope field(s): {', '.join(sorted(unknown))}.")
        op = envelope.get("op")
        if op not in _ALL_OPS:
            return request_id, None, AccessRefusal(
                "UNKNOWN_OP", "unknown_op",
                "Call capabilities for the operations this server "
                "implements.")
        params = envelope.get("params") or {}
        if not isinstance(params, dict):
            return request_id, None, AccessRefusal(
                "INVALID_REQUEST", "params_not_object",
                "params must be a JSON object.")
        unknown_params = set(params) - _PARAMS[op]
        if unknown_params:
            return request_id, None, AccessRefusal(
                "UNKNOWN_FIELD", "unknown_param",
                f"Unknown param(s) for {op}: "
                f"{', '.join(sorted(unknown_params))}.")
        try:
            if op == "health":
                return request_id, self._health(), None
            record = self._authenticate(envelope.get("auth"), op)
            principal = Principal(record["subject"],
                                  frozenset(record["scopes"]))
            if op in _OPERATOR_OPS and not record["operator"]:
                self._access_audit(op, record, "OPERATOR_REQUIRED",
                                   "not_operator")
                return request_id, None, AccessRefusal(
                    "OPERATOR_REQUIRED", "not_operator",
                    "This operation is operator-only.")
            result = self._call(op, principal, params, request_id, record)
            return request_id, result, None
        except (Refusal, AccessRefusal) as refusal:
            return request_id, None, refusal
        except Exception as exc:  # never a traceback on the wire
            print(f"btse-access: INTERNAL during {op}: "
                  f"{type(exc).__name__}: {exc}", file=sys.stderr)
            return request_id, None, AccessRefusal(
                "INTERNAL", type(exc).__name__.lower(),
                "An unexpected server-side failure; the detail is in "
                "the server log only.")

    def _authenticate(self, auth, op: str) -> dict:
        if not isinstance(auth, dict):
            self._access_audit(op, None, "AUTH_REQUIRED", "no_token")
            raise AccessRefusal("AUTH_REQUIRED", "token_required",
                                "This operation requires a local token.")
        try:
            return token_layer.verify(self._tokens_dir, auth.get("token_id"),
                                      auth.get("secret"), now=self._clock())
        except AccessRefusal as refusal:
            self._access_audit(op, None, refusal.code, refusal.reason,
                               token_id=auth.get("token_id"))
            raise

    def _call(self, op, principal, params, request_id, record):
        service = self._service
        if op == "capabilities":
            return self._capabilities(record)
        if op == "admit":
            request = params.get("request")
            if not isinstance(request, dict):
                raise AccessRefusal("INVALID_REQUEST", "request_not_object",
                                    "admit requires a request object.")
            return service.admit(principal, request,
                                 descriptor=params.get("descriptor"),
                                 request_id=request_id)
        if op == "read":
            return service.read(principal, params.get("task_id"),
                                request_id=request_id)
        if op == "queue":
            return service.queue(principal, limit=params.get("limit", 100),
                                 request_id=request_id,
                                 after=params.get("after"))
        if op == "cancel":
            return service.cancel(principal, params.get("task_id"),
                                  request_id=request_id)
        if op == "audit":
            return service.audit(principal, limit=params.get("limit", 100),
                                 request_id=request_id,
                                 after=params.get("after"))
        if op == "run_next":
            self._access_audit(op, record, "ok", None)
            return {"task": service.run_next()}
        if op == "retire":
            retired = service.retire_tombstones(
                params.get("task_ids"),
                consumer_acknowledged=params.get("consumer_acknowledged"))
            return {"retired": retired}
        if op == "retention":
            return service.retention_stats()
        raise AccessRefusal("UNKNOWN_OP", "unknown_op")  # unreachable

    # -- surfaces ----------------------------------------------------------

    def _health(self) -> dict:
        return {"schema": SCHEMA, "status": "ok", "tier": "L0",
                "engine": self._engine, "transport": "unix-local"}

    def _capabilities(self, record: dict) -> dict:
        caps = dict(self._service.capabilities())
        caps.update({
            "schema": "btse-access-capabilities/v1",
            "transport": "unix-local",
            "wire": "length-prefixed JSON frames (4-byte big-endian "
                    "length + UTF-8 JSON), one request object per frame",
            "max_frame_bytes": MAX_FRAME_BYTES,
            "credentials": "local token files, HLIB-shaped (issuer, "
                           "subject, audience btse-v1, scopes, expiry, "
                           "revocation) -- a local contract mechanism, "
                           "NOT HLIB integration",
            "authentication": "token_id + secret per request, verified "
                              "against the operator's token records",
            "scopes_held": sorted(record["scopes"]),
            "operator": bool(record["operator"]),
            "subject": record["subject"],
            "operations": {
                "health": "no token",
                "capabilities": "any valid token",
                "admit": "scope per intent: observe or acquire",
                "read": "scope read; own tasks only",
                "queue": "scope read; own tasks only, paged",
                "cancel": "scope cancel; own tasks only",
                "audit": "scope read; own events only, paged",
                "run_next": "operator token only",
                "retire": "operator token only",
                "retention": "operator token only",
            },
            "evidence_levels": _EVIDENCE_LEVELS,
            "error_table": "btse-error-table/v1, shipped as "
                           "btse_access/errors.json and carried in every "
                           "refusal as code/reason/message/unblock",
            "not_run": self._not_run(),
        })
        return caps

    def _not_run(self) -> list:
        if self._engine == "libtorrent":
            # The adapter runs the protected configuration proven in
            # S2 Stage C (run 4): DHT discovery via the session alert
            # path and BEP9 metadata, synthetic fixture bindings only.
            return ["live vantage or traffic beyond the operator's "
                    "synthetic fixture bindings", "remote or shared "
                    "access", "HLIB integration",
                    "web or assistive-tech surfaces", "native work",
                    "acceptance"]
        return ["real engine", "live vantage or traffic",
                "DHT peer discovery via the session API "
                "(functional UNKNOWN: values-carrying replies "
                "reached the probe's port in GHA run 3 but "
                "never surfaced as dht_get_peers_reply alerts)",
                "remote or shared access", "HLIB integration",
                "web or assistive-tech surfaces", "native work",
                "acceptance"]

    def _access_audit(self, op, record, outcome, reason, token_id=None):
        row = {"at": format_timestamp(self._clock()), "op": op,
               "outcome": outcome, "reason": reason,
               "subject": record.get("subject") if record else None,
               "token_id": record.get("token_id") if record else token_id}
        try:
            with self._audit_lock:
                with open(self._root / "access-audit.jsonl", "a",
                          encoding="utf-8") as handle:
                    handle.write(json.dumps(row, sort_keys=True) + "\n")
        except OSError:
            pass  # auditing must never take the service down with it
