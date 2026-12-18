"""Stage B access-layer tests: real Unix socket, real token files.

Covers the auth matrix per scope, cross-principal isolation over the
wire, malformed/oversize frames, idempotency replay and CONFLICT over
the wire, expired/revoked tokens, socket permissions, restart with
tasks in flight, and the truthfulness of capabilities and errors.json.
"""

import json
import os
import socket
import struct
import threading
from pathlib import Path

from btse_access import tokens as token_layer
from btse_access.client import AccessClient, AccessError
from btse_access.errors import CODES
from btse_access.framing import write_frame
from tests.helpers import ALL_SCOPES, T0, AccessCase, observe


def raw_call(socket_path, payload: bytes):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.connect(str(socket_path))
        sock.sendall(struct.pack(">I", len(payload)) + payload)
        header = b""
        while len(header) < 4:
            chunk = sock.recv(4 - len(header))
            if not chunk:
                return None
            header += chunk
        (length,) = struct.unpack(">I", header)
        body = b""
        while len(body) < length:
            chunk = sock.recv(length - len(body))
            if not chunk:
                break
            body += chunk
        return json.loads(body.decode("utf-8"))


class WireBasics(AccessCase):
    def test_health_needs_no_token(self):
        self.server()
        client = AccessClient(self.socket_path)
        self.assertEqual(client.health()["status"], "ok")

    def test_socket_and_dir_permissions(self):
        self.server()
        self.assertEqual(self.socket_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.socket_path.parent.stat().st_mode & 0o777,
                         0o700)

    def test_full_flow_over_the_wire(self):
        _, alice_file = self.issue("alice")
        _, op_file = self.issue("operator", scopes=("read",), operator=True)
        self.server()
        alice = AccessClient(self.socket_path, alice_file)
        operator = AccessClient(self.socket_path, op_file)
        admitted = alice.admit(observe("w-1"), request_id="req-1")
        task_id = admitted["task"]["task_id"]
        self.assertEqual(admitted["task"]["state"], "QUEUED")
        task = operator.run_next()
        self.assertEqual((task["task_id"], task["state"]),
                         (task_id, "VERIFIED"))
        self.assertEqual(alice.read(task_id)["state"], "VERIFIED")
        second = alice.admit(observe("w-2"))
        self.assertEqual(
            alice.cancel(second["task"]["task_id"])["state"], "CANCELLED")
        actions = {e["action"] for e in alice.audit()}
        self.assertTrue({"admit", "cancel"} <= actions)

    def test_capabilities_tell_the_truth(self):
        _, alice_file = self.issue("alice", scopes=("observe", "read"))
        self.server()
        caps = AccessClient(self.socket_path, alice_file).capabilities()
        self.assertEqual(caps["engine"], "fake")
        self.assertEqual(caps["transport"], "unix-local")
        self.assertEqual(caps["scopes_held"], ["observe", "read"])
        self.assertFalse(caps["operator"])
        self.assertIn("global absence",
                      caps["evidence_levels"]["EMPTY_SAMPLE"])
        self.assertIn("NOT HLIB", caps["credentials"])
        self.assertTrue(any("DHT" in item for item in caps["not_run"]))

    def test_idempotency_replay_and_conflict_over_the_wire(self):
        _, alice_file = self.issue("alice")
        self.server()
        alice = AccessClient(self.socket_path, alice_file)
        first = alice.admit(observe("dup-1"))
        replay = alice.admit(observe("dup-1"))
        self.assertTrue(replay["idempotent"])
        self.assertEqual(replay["task"]["task_id"],
                         first["task"]["task_id"])
        with self.assertRaises(AccessError) as caught:
            alice.admit(observe("dup-1", budget_seconds=45))
        self.assertEqual(caught.exception.code, "CONFLICT")
        self.assertTrue(caught.exception.unblock)


class AuthMatrix(AccessCase):
    def setUp(self):
        super().setUp()
        self.server()

    def client(self, subject, scopes=ALL_SCOPES, **kwargs):
        _, path = self.issue(subject, scopes=scopes, **kwargs)
        return AccessClient(self.socket_path, path)

    def test_no_token_is_auth_required(self):
        with self.assertRaises(AccessError) as caught:
            AccessClient(self.socket_path).capabilities()
        self.assertEqual(caught.exception.code, "AUTH_REQUIRED")

    def test_bad_secret_is_auth_invalid(self):
        _, path = self.issue("alice")
        token = json.loads(Path(path).read_text())
        token["secret"] = "0" * 64
        Path(path).write_text(json.dumps(token))
        with self.assertRaises(AccessError) as caught:
            AccessClient(self.socket_path, path).capabilities()
        self.assertEqual(caught.exception.code, "AUTH_INVALID")

    def test_unknown_token_is_auth_invalid(self):
        _, path = self.issue("alice")
        token = json.loads(Path(path).read_text())
        token["token_id"] = "tok-0000000000000000"
        Path(path).write_text(json.dumps(token))
        with self.assertRaises(AccessError) as caught:
            AccessClient(self.socket_path, path).capabilities()
        self.assertEqual(caught.exception.code, "AUTH_INVALID")

    def test_expired_token(self):
        client = self.client("alice", ttl_hours=-1)
        with self.assertRaises(AccessError) as caught:
            client.capabilities()
        self.assertEqual(caught.exception.code, "AUTH_EXPIRED")

    def test_revoked_token(self):
        summary, path = self.issue("alice")
        self.assertTrue(token_layer.revoke(self.tokens_dir,
                                           summary["token_id"]))
        with self.assertRaises(AccessError) as caught:
            AccessClient(self.socket_path, path).capabilities()
        self.assertEqual(caught.exception.code, "AUTH_REVOKED")

    def test_scope_matrix(self):
        reader = self.client("reader", scopes=("read",))
        with self.assertRaises(AccessError) as caught:
            reader.admit(observe("s-1"))
        self.assertEqual(caught.exception.code, "SCOPE_DENIED")
        observer = self.client("watcher", scopes=("observe",))
        admitted = observer.admit(observe("s-2"))
        with self.assertRaises(AccessError) as caught:
            observer.read(admitted["task"]["task_id"])
        self.assertEqual(caught.exception.code, "SCOPE_DENIED")
        with self.assertRaises(AccessError) as caught:
            observer.cancel(admitted["task"]["task_id"])
        self.assertEqual(caught.exception.code, "SCOPE_DENIED")

    def test_operator_ops_require_operator_token(self):
        alice = self.client("alice")
        alice.admit(observe("op-1"))
        for call in (alice.run_next, alice.retention):
            with self.assertRaises(AccessError) as caught:
                call()
            self.assertEqual(caught.exception.code, "OPERATOR_REQUIRED")
        with self.assertRaises(AccessError) as caught:
            alice.retire([], True)
        self.assertEqual(caught.exception.code, "OPERATOR_REQUIRED")

    def test_auth_failures_are_audited_without_secrets(self):
        anon = AccessClient(self.socket_path)
        with self.assertRaises(AccessError):
            anon.capabilities()
        log = (self.root / "access-audit.jsonl").read_text()
        self.assertIn("AUTH_REQUIRED", log)
        self.assertNotIn("secret", log)


class CrossPrincipal(AccessCase):
    def test_isolation_over_the_wire(self):
        _, alice_file = self.issue("alice")
        _, bob_file = self.issue("bob")
        self.server()
        alice = AccessClient(self.socket_path, alice_file)
        bob = AccessClient(self.socket_path, bob_file)
        task_id = alice.admit(observe("x-1"))["task"]["task_id"]
        with self.assertRaises(AccessError) as caught:
            bob.read(task_id)
        self.assertEqual(caught.exception.code, "NOT_FOUND")
        with self.assertRaises(AccessError) as caught:
            bob.cancel(task_id)
        self.assertEqual(caught.exception.code, "NOT_FOUND")
        self.assertEqual(bob.queue(), [])
        # Bob's audit page holds only Bob's own events -- here, his two
        # denied attempts.  None of Alice's activity is visible in it.
        events = bob.audit()
        self.assertTrue(events)
        self.assertTrue(all(e["principal"] == "bob" for e in events))
        self.assertNotIn("admit", {e["action"] for e in events})
        self.assertTrue(all(
            e["outcome"] in ("NOT_FOUND", "ok") for e in events))
        # Same idempotency key + same spec under another principal is a
        # different task (keys are namespaced per principal in S1).
        bobs = bob.admit(observe("x-1"))
        self.assertNotEqual(bobs["task"]["task_id"], task_id)
        self.assertFalse(bobs["idempotent"])


class Framing(AccessCase):
    def setUp(self):
        super().setUp()
        self.server()

    def test_oversize_frame_refused_from_the_header(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(str(self.socket_path))
            sock.sendall(struct.pack(">I", 10_000_000))
            header = sock.recv(4)
            (length,) = struct.unpack(">I", header)
            body = sock.recv(length)
            response = json.loads(body.decode("utf-8"))
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "REQUEST_TOO_LARGE")

    def test_non_json_frame_is_a_clean_refusal(self):
        response = raw_call(self.socket_path, b"this is not json")
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "INVALID_REQUEST")
        self.assertNotIn("Traceback", json.dumps(response))

    def test_truncated_frame_does_not_wedge_the_server(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(str(self.socket_path))
            sock.sendall(struct.pack(">I", 500) + b"{}")  # lies, then EOF
        _, alice_file = self.issue("alice")
        caps = AccessClient(self.socket_path, alice_file).capabilities()
        self.assertEqual(caps["transport"], "unix-local")

    def test_unknown_op_and_unknown_fields(self):
        _, alice_file = self.issue("alice")
        token = json.loads(Path(alice_file).read_text())
        auth = {"token_id": token["token_id"], "secret": token["secret"]}
        response = raw_call(self.socket_path, json.dumps(
            {"op": "explode", "auth": auth}).encode())
        self.assertEqual(response["error"]["code"], "UNKNOWN_OP")
        response = raw_call(self.socket_path, json.dumps(
            {"op": "read", "auth": auth, "params": {"task_id": "x"},
             "surprise": 1}).encode())
        self.assertEqual(response["error"]["code"], "UNKNOWN_FIELD")
        response = raw_call(self.socket_path, json.dumps(
            {"op": "read", "auth": auth,
             "params": {"task_id": "x", "route": "wan"}}).encode())
        self.assertEqual(response["error"]["code"], "UNKNOWN_FIELD")


class RestartAndConcurrency(AccessCase):
    def test_restart_with_tasks_in_flight(self):
        _, alice_file = self.issue("alice")
        _, op_file = self.issue("operator", scopes=("read",), operator=True)
        server = self.server()
        alice = AccessClient(self.socket_path, alice_file)
        task_id = alice.admit(observe("r-1"))["task"]["task_id"]
        server.close()
        self._servers.remove(server)
        self.server()
        alice = AccessClient(self.socket_path, alice_file)
        self.assertEqual(alice.read(task_id)["state"], "QUEUED")
        task = AccessClient(self.socket_path, op_file).run_next()
        self.assertEqual(task["state"], "VERIFIED")

    def test_parallel_clients_no_errors(self):
        _, op_file = self.issue("operator", scopes=("read",), operator=True)
        self.server()
        operator = AccessClient(self.socket_path, op_file)
        errors = []

        def work(n):
            try:
                _, path = self.issue(f"user{n}", scopes=("observe", "read",
                                                          "cancel"))
                client = AccessClient(self.socket_path, path)
                admitted = client.admit(observe(f"p-{n}"))
                client.queue()
                client.cancel(admitted["task"]["task_id"])
            except Exception as exc:  # collected and asserted below
                errors.append(exc)

        threads = [threading.Thread(target=work, args=(n,))
                   for n in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(errors, [])
        self.assertIsNone(operator.run_next())


class ErrorTable(AccessCase):
    def test_table_covers_frozen_and_access_codes(self):
        frozen = {"INVALID_REQUEST", "UNKNOWN_FIELD", "REQUEST_TOO_LARGE",
                  "INVALID_INFOHASH", "INVALID_MAGNET", "SCOPE_DENIED",
                  "POLICY_BLOCKED", "CONFLICT", "CAPACITY_EXCEEDED",
                  "NOT_FOUND", "TASK_TERMINAL", "INVALID_TRANSITION",
                  "ENGINE_NOT_AVAILABLE", "OBSERVATION_NOT_VERIFIED",
                  "MANIFEST_POLICY_EXCEEDED"}
        access = {"AUTH_REQUIRED", "AUTH_INVALID", "AUTH_EXPIRED",
                  "AUTH_REVOKED", "OPERATOR_REQUIRED", "BAD_FRAME",
                  "UNKNOWN_OP", "INTERNAL"}
        self.assertTrue(frozen <= set(CODES))
        self.assertTrue(access <= set(CODES))
        for code, entry in CODES.items():
            self.assertTrue(entry["meaning"], code)
            self.assertTrue(entry["unblock"], code)
