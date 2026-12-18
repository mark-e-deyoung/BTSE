"""Independent-review blockers S1-1..S1-5, each as reproduced, plus the
cheap raw-exception edges named in the same reviews.  Generated values only.
"""

import io
import json
import shutil
import sqlite3

from btse_s1 import (Principal, Refusal, descriptor_infohash,
                     parse_json_bytes, synthetic_vantage, validate_descriptor)
from btse_s1.cli import main
from tests.helpers import (ALICE, ALPHA, BOB, T0, ServiceCase, acquire,
                           observe)


def answer(callable_, *args, **kwargs):
    try:
        callable_(*args, **kwargs)
    except Refusal as refusal:
        return (refusal.code, refusal.reason, refusal.as_dict()["message"])
    raise AssertionError("expected a Refusal")


class Pagination(ServiceCase):
    def test_queue_cursor_reaches_past_100_tombstones(self):
        service = self.service()
        for n in range(105):
            task = service.admit(ALICE, observe(f"pg-{n}"))["task"]
            service.cancel(ALICE, task["task_id"])
        queued = service.admit(ALICE, observe("pg-new"))["task"]
        first = service.queue(ALICE)
        self.assertEqual([r["sequence"] for r in first], list(range(1, 101)))
        rest = service.queue(ALICE, after=first[-1]["task_id"])
        self.assertEqual([r["sequence"] for r in rest], list(range(101, 107)))
        self.assertEqual((rest[-1]["task_id"], rest[-1]["state"]),
                         (queued["task_id"], "QUEUED"))
        self.assertEqual(service.queue(ALICE, after=queued["task_id"]), [])
        self.assertNotIn("fifo", first[0])
        # Absent, malformed, unhashable, and cross-principal cursors agree.
        bobs = service.admit(BOB, observe("pg-bob"))["task"]["task_id"]
        for cursor in ("0" * 64, "nope", ["x"], bobs):
            with self.subTest(cursor=repr(cursor)[:20]):
                refusal = self.assertRefusal(
                    "INVALID_REQUEST", service.queue, ALICE, after=cursor)
                self.assertEqual(refusal.reason, "bad_cursor")

    def test_audit_cursor_reaches_past_100_events(self):
        service = self.service()
        for _ in range(105):
            self.assertRefusal("INVALID_REQUEST", service.admit_bytes,
                               ALICE, b"{")
        first = service.audit(ALICE)
        self.assertEqual(len(first), 100)
        self.assertNotIn("id", first[0])  # random event IDs, no global count
        rest = service.audit(ALICE, after=first[-1]["event_id"])
        self.assertEqual(len(rest), 5)
        seen = [e["event_id"] for e in first + rest]
        self.assertEqual(len(set(seen)), 105)
        for cursor in ("0" * 32, "nope", 7):
            refusal = self.assertRefusal("INVALID_REQUEST", service.audit,
                                         ALICE, after=cursor)
            self.assertEqual(refusal.reason, "bad_cursor")

    def test_surrogate_cursor_is_one_audited_bad_cursor(self):
        # S1-5: a lone-surrogate (or surrogateescaped) cursor reached
        # SQLite binding as a raw, unaudited UnicodeEncodeError.
        service = self.service()
        escaped = b"\xff\xfe".decode("utf-8", "surrogateescape")
        queue = answer(service.queue, ALICE, after="0" * 64)
        self.assertEqual(answer(service.queue, ALICE, after="\ud800"), queue)
        self.assertEqual(answer(service.queue, ALICE, after=escaped), queue)
        audit = answer(service.audit, ALICE, after="0" * 32)
        self.assertEqual(answer(service.audit, ALICE, after="\udfff"), audit)
        self.assertEqual(answer(service.audit, ALICE, after=escaped), audit)
        self.assertEqual((queue[:2], audit[:2]),
                         (("INVALID_REQUEST", "bad_cursor"),) * 2)
        # Each refusal audited exactly once; the cursor itself not stored.
        events = service.audit(ALICE)
        self.assertEqual([(e["action"], e["outcome"], e["reason"],
                           e["task_id"]) for e in events],
                         [("queue", "INVALID_REQUEST", "bad_cursor", None)] * 3
                         + [("audit", "INVALID_REQUEST", "bad_cursor", None)] * 3)

    def test_cli_invalid_utf8_after_is_json_exit_2(self):
        # S1-5 through the CLI: invalid-UTF-8 argv bytes arrive
        # surrogateescaped and used to exit 1 with a traceback.
        escaped = b"\xff".decode("utf-8", "surrogateescape")
        for command in ("queue", "audit"):
            with self.subTest(command=command):
                out, err = io.StringIO(), io.StringIO()
                code = main(["--root", str(self.root), "--engine", "fake",
                             "--now", "2026-12-17T10:00:00Z", command,
                             "--principal", "alice", "--scopes", "read",
                             "--after", escaped],
                            stdin=io.BytesIO(), stdout=out, stderr=err)
                self.assertEqual((code, out.getvalue()), (2, ""))
                self.assertEqual(json.loads(err.getvalue())["refusal"]["reason"],
                                 "bad_cursor")
        service = self.service()
        self.assertEqual([(e["action"], e["reason"])
                          for e in service.audit(ALICE)],
                         [("queue", "bad_cursor"), ("audit", "bad_cursor")])


class SurrogatesAndAuditGaps(ServiceCase):
    def test_lone_surrogate_refused_audited_and_cli_exit_2(self):
        service = self.service(descriptors=[])
        descriptor = {**ALPHA, "files": [{"display_name": "\ud800",
                                          "size_bytes": 1}]}
        envelope = {"schema": "btse-s1-admit/v1", "request": observe("sg-1"),
                    "descriptor": descriptor}
        data = json.dumps(envelope).encode("ascii")  # carries the escape
        self.assertIn(b"\\ud800", data)
        refusal = self.assertRefusal("INVALID_REQUEST", service.admit_bytes,
                                     ALICE, data)
        self.assertEqual(refusal.reason, "lone_surrogate")
        self.assertEqual([(e["outcome"], e["reason"])
                          for e in service.audit(ALICE)],
                         [("INVALID_REQUEST", "lone_surrogate")])
        for bad in (b'{"\\ud800": 1}', b'{"a": "\\udfff"}'):
            with self.assertRaises(Refusal) as caught:
                parse_json_bytes(bad)
            self.assertEqual(caught.exception.reason, "lone_surrogate")
        self.assertEqual(parse_json_bytes(b'{"a": "\\ud83d\\ude00"}'),
                         {"a": "\U0001f600"})  # a real pair still passes
        # Dict path, descriptor validator, and the hash helper agree.
        self.assertRefusal("INVALID_REQUEST", service.admit, ALICE,
                           observe("sg-2"), descriptor=descriptor)
        self.assertRefusal("INVALID_REQUEST", validate_descriptor, descriptor)
        self.assertRefusal("INVALID_REQUEST", descriptor_infohash, descriptor)
        service.close()
        out, err = io.StringIO(), io.StringIO()
        code = main(["--root", str(self.root), "--engine", "fake",
                     "--now", "2026-12-17T10:00:00Z", "admit",
                     "--principal", "alice", "--scopes", "observe,read"],
                    stdin=io.BytesIO(data), stdout=out, stderr=err)
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(err.getvalue())["refusal"]["reason"],
                         "lone_surrogate")

    def test_bad_arguments_and_empty_worker_are_audited(self):
        service = self.service()
        self.assertRefusal("INVALID_REQUEST", service.queue, ALICE, limit=0)
        self.assertRefusal("INVALID_REQUEST", service.audit, ALICE, limit=101)
        self.assertRefusal("INVALID_REQUEST", service.read, ALICE, "0" * 64,
                           request_id="bad id!")
        self.assertRefusal("INVALID_REQUEST", service.admit, ALICE,
                           observe("ag-1"), request_id="x" * 200)
        self.assertRefusal("INVALID_REQUEST", service.admit, "alice",
                           observe("ag-2"))
        self.assertIsNone(service.run_next())
        self.assertRefusal("INVALID_REQUEST", service.retire_tombstones,
                           [["unhashable"]], consumer_acknowledged=True)
        self.assertRefusal("INVALID_REQUEST", service.retire_tombstones,
                           ["0" * 64], consumer_acknowledged="yes")
        reasons = [e["reason"] for e in service.audit(ALICE)]
        self.assertEqual(reasons, ["bad_limit", "bad_limit", "bad_id",
                                   "bad_id"])
        rows = [(r[0], r[1], r[2], r[3]) for r in service._db.execute(
            "SELECT principal, action, outcome, reason FROM s1_audit"
            " WHERE principal LIKE '!%' ORDER BY id")]
        self.assertEqual(rows, [("!unknown", "admit", "INVALID_REQUEST",
                                 "bad_principal"),
                                ("!operator", "run_next", "empty", None),
                                ("!operator", "retire", "INVALID_REQUEST",
                                 "bad_task_ids"),
                                ("!operator", "retire", "INVALID_REQUEST",
                                 "bad_ack")])


class StorePreflight(ServiceCase):
    def _inject(self, sql, parameters=()):
        db = sqlite3.connect(self.root / "btse.sqlite3")
        db.execute(sql, parameters)
        db.commit()
        db.close()

    def _reset(self):
        shutil.rmtree(self.root)

    def test_invalid_utf8_in_any_table_refused_cleanly(self):
        injections = [
            "UPDATE s1_audit SET request_id = CAST(x'fffe' AS TEXT)",
            "UPDATE s1_descriptors SET descriptor_json = CAST(x'fffe' AS TEXT)",
            "UPDATE s1_queue SET task_id = CAST(x'fffe' AS TEXT)",
            "UPDATE s1_retired SET retired_at = CAST(x'fffe' AS TEXT)",
        ]
        for sql in injections:
            with self.subTest(sql=sql[:40]):
                service = self.service()
                task = service.admit(ALICE, observe("pf-1"))["task"]
                service.cancel(ALICE, task["task_id"])
                other = service.admit(ALICE, observe("pf-2"))["task"]
                service.cancel(ALICE, other["task_id"])
                service.retire_tombstones([other["task_id"]],
                                          consumer_acknowledged=True)
                service.close()
                self._inject(sql)
                refusal = self.assertRefusal("INVALID_REQUEST", self.service)
                self.assertEqual(refusal.reason, "store_text_not_utf8")
                self.assertTrue((self.root / "btse.sqlite3").exists())
                self._reset()

    def test_torn_descriptor_refused_at_open_not_raw_at_use(self):
        surrogate = json.dumps({**ALPHA, "files": [
            {"display_name": "\ud800", "size_bytes": 1}]})
        injections = [
            ("UPDATE s1_descriptors SET descriptor_json = '{nope'", ()),
            ("UPDATE s1_descriptors SET descriptor_json = '{\"bogus\": 1}'", ()),
            ("UPDATE s1_descriptors SET fixture_id = 'fixture-other'", ()),
            ("UPDATE s1_descriptors SET descriptor_json = ?", (surrogate,)),
        ]
        for sql, parameters in injections:
            with self.subTest(sql=sql[:50]):
                service = self.service(descriptors=[ALPHA])
                service.close()
                self._inject(sql, parameters)
                refusal = self.assertRefusal("INVALID_REQUEST", self.service,
                                             descriptors=[])
                self.assertEqual(refusal.reason, "store_descriptor_invalid")
                self.assertTrue((self.root / "btse.sqlite3").exists())
                self._reset()

    def test_deep_torn_descriptor_refused_at_open_not_recursion(self):
        # S1-5 pass: ~50,000-deep stored JSON raised raw RecursionError
        # at open (only manual corruption can reach it; admission is
        # byte- and depth-bounded).
        service = self.service(descriptors=[ALPHA])
        service.close()
        self._inject("UPDATE s1_descriptors SET descriptor_json = ?",
                     ("[" * 50_000 + "]" * 50_000,))
        refusal = self.assertRefusal("INVALID_REQUEST", self.service,
                                     descriptors=[])
        self.assertEqual(refusal.reason, "store_descriptor_invalid")
        self.assertTrue((self.root / "btse.sqlite3").exists())
        db = sqlite3.connect(self.root / "btse.sqlite3")
        self.assertEqual(db.execute("SELECT COUNT(*) FROM s1_descriptors")
                         .fetchone()[0], 1)  # nothing deleted
        db.close()

    def test_pre_fix_store_migrates(self):
        service = self.service()
        task = service.admit(ALICE, observe("mg-1"))["task"]
        service.run_next()
        service.close()
        db = sqlite3.connect(self.root / "btse.sqlite3")
        rows = db.execute("SELECT infohash, fixture_id, descriptor_json"
                          " FROM s1_descriptors").fetchall()
        db.execute("DROP TABLE s1_descriptors")
        db.execute("CREATE TABLE s1_descriptors (infohash TEXT NOT NULL"
                   " PRIMARY KEY, fixture_id TEXT NOT NULL UNIQUE,"
                   " descriptor_json TEXT NOT NULL)")
        db.executemany("INSERT INTO s1_descriptors VALUES (?, ?, ?)", rows)
        db.execute("DROP INDEX s1_audit_event_id")
        db.execute("ALTER TABLE s1_audit DROP COLUMN event_id")
        db.execute("UPDATE s1_audit SET principal = 'operator'"
                   " WHERE action = 'run_next'")
        db.commit()
        db.close()
        service = self.service(descriptors=[])
        # Old global descriptors are operator-shared; the task survives,
        # audit rows gain event IDs, and "operator" reads no operator rows.
        self.assertEqual(service.read(ALICE, task["task_id"])["state"],
                         "VERIFIED")
        self.assertTrue(all(e["event_id"] for e in service.audit(ALICE)))
        self.assertEqual(service.audit(Principal("operator", {"read"})), [])
        self.assertEqual(service.admit(BOB, observe("mg-2"))["task"]["state"],
                         "QUEUED")


class OwnershipOracles(ServiceCase):
    def _alice_observation(self, service, **overrides):
        task = service.admit(ALICE, observe("oo-obs", want_metadata=True,
                                            **overrides))["task"]
        service.run_next()
        return service.read(ALICE, task["task_id"])["result_id"]

    def test_cross_principal_basis_answers_exactly_as_absent(self):
        service = self.service()
        oid = self._alice_observation(service)
        service.admit(BOB, acquire("oo-exist"))
        retired = service.admit(BOB, acquire("oo-ret"))["task"]
        service.cancel(BOB, retired["task_id"])
        service.retire_tombstones([retired["task_id"]],
                                  consumer_acknowledged=True)
        cases = [
            ("oo-a", {}), ("oo-b", {"vantage_id": "no-such"}),
            ("oo-exist", {}), ("oo-exist", {"vantage_id": "no-such"}),
            ("oo-ret", {}), ("oo-ret", {"vantage_id": "no-such"}),
        ]
        for key, extra in cases:
            with self.subTest(key=key, extra=extra):
                cross = answer(service.admit, BOB, acquire(
                    key, observation_id=oid,
                    acknowledge_metadata_fetch=..., **extra))
                absent = answer(service.admit, BOB, acquire(
                    key, observation_id="absent-obs-1",
                    acknowledge_metadata_fetch=..., **extra))
                self.assertEqual(cross, absent)
                self.assertNotIn(oid, cross[2])
        self.clock.advance(days=8)  # expired vantage: still one answer
        cross = answer(service.admit, BOB, acquire(
            "oo-exp", observation_id=oid, acknowledge_metadata_fetch=...))
        absent = answer(service.admit, BOB, acquire(
            "oo-exp", observation_id="absent-obs-1",
            acknowledge_metadata_fetch=...))
        self.assertEqual(cross, absent)
        self.assertEqual(cross[1], "vantage_expired")

    def test_cross_principal_basis_omitted_vantage_and_full_queue(self):
        service = self.service(vantages=[
            synthetic_vantage(T0),
            synthetic_vantage(T0, vantage_id="s1-second")])
        oid = self._alice_observation(service, vantage_id="s1-synthetic")
        for basis in (oid, "absent-obs-1"):
            got = answer(service.admit, BOB, acquire(
                "oo-multi", observation_id=basis,
                acknowledge_metadata_fetch=...))
            self.assertEqual(got[:2], ("INVALID_REQUEST", "vantage_required"))
        service.close()
        self._reset_root()
        service = self.service(max_active_tasks=1)
        oid = self._alice_observation(service)
        service.admit(ALICE, observe("oo-fill"))
        cross = answer(service.admit, BOB, acquire(
            "oo-full", observation_id=oid, acknowledge_metadata_fetch=...))
        absent = answer(service.admit, BOB, acquire(
            "oo-full", observation_id="absent-obs-1",
            acknowledge_metadata_fetch=...))
        self.assertEqual(cross, absent)

    def _reset_root(self):
        shutil.rmtree(self.root)

    def test_own_sequence_and_capacity_message_carry_no_global_count(self):
        service = self.service(max_active_tasks=4)
        for n in range(3):
            service.admit(ALICE, observe(f"lk-{n}"))
        bobs = service.admit(BOB, observe("lk-bob"))
        self.assertEqual(bobs["queue_sequence"], 1)  # not 4
        self.assertEqual([r["sequence"] for r in service.queue(BOB)], [1])
        self.assertEqual([r["sequence"] for r in service.queue(ALICE)],
                         [1, 2, 3])
        refusal = self.assertRefusal("CAPACITY_EXCEEDED", service.admit,
                                     BOB, observe("lk-full"))
        self.assertEqual(refusal.reason, "active_capacity_full")
        self.assertFalse(any(c.isdigit()
                             for c in refusal.as_dict()["message"]))

    def test_descriptor_registry_is_per_principal_plus_shared(self):
        service = self.service(descriptors=[])
        private = {**ALPHA, "fixture_id": "fixture-private"}
        private_hash = descriptor_infohash(private)
        service.admit(ALICE, observe("dr-1", infohash=private_hash),
                      descriptor=private)
        # By hash alone, Alice's fixture is exactly an unregistered one.
        refusal = self.assertRefusal(
            "POLICY_BLOCKED", service.admit, BOB,
            observe("dr-2", infohash=private_hash))
        self.assertEqual(refusal.reason, "synthetic_fixture_required")
        # The same fixture_id under Bob neither blocks nor is revealed.
        his = {**private, "piece_length": 512}
        service.admit(BOB, observe("dr-3", infohash=descriptor_infohash(his)),
                      descriptor=his)
        # A conflict with one's own fixture_id still conflicts.
        changed = {**private, "piece_length": 256}
        self.assertRefusal(
            "CONFLICT", service.admit, ALICE,
            observe("dr-4", infohash=descriptor_infohash(changed)),
            descriptor=changed)
        self.assertEqual([service.run_next()["state"] for _ in range(2)],
                         ["VERIFIED", "VERIFIED"])  # each finds its own

    def test_shared_descriptors_and_operator_principal(self):
        service = self.service()  # builtins are operator-installed shared
        service.admit(ALICE, observe("sh-1"))
        service.admit(BOB, observe("sh-2"))
        service.run_next()
        changed = {**ALPHA, "piece_length": 2048}
        self.assertRefusal(
            "CONFLICT", service.admit, BOB,
            observe("sh-3", infohash=descriptor_infohash(changed)),
            descriptor=changed)
        operator = Principal("operator", {"read", "cancel"})
        self.assertEqual(service.audit(operator), [])
        self.assertEqual(service.queue(operator), [])


class CheapEdges(ServiceCase):
    def test_deep_and_cyclic_dicts_refused_not_recursion(self):
        service = self.service()
        deep = current = {}
        for _ in range(10_000):
            current["x"] = {}
            current = current["x"]
        refusal = self.assertRefusal("INVALID_REQUEST", service.admit, ALICE,
                                     observe("dp-1", extra=deep))
        self.assertEqual(refusal.reason, "json_too_deep")
        cyclic = observe("dp-2")
        cyclic["extra"] = cyclic
        refusal = self.assertRefusal("INVALID_REQUEST", service.admit, ALICE,
                                     cyclic)
        self.assertEqual(refusal.reason, "json_too_deep")

    def test_closed_service_refuses_cleanly(self):
        service = self.service()
        service.close()
        calls = [
            lambda: service.admit(ALICE, observe("cl-1")),
            lambda: service.admit_bytes(ALICE, b"{}"),
            lambda: service.read(ALICE, "0" * 64),
            lambda: service.cancel(ALICE, "0" * 64),
            lambda: service.queue(ALICE), lambda: service.audit(ALICE),
            service.run_next, service.retention_stats, service.capabilities,
            lambda: service.retire_tombstones(["0" * 64],
                                              consumer_acknowledged=True),
        ]
        for call in calls:
            self.assertEqual(
                self.assertRefusal("INVALID_REQUEST", call).reason,
                "service_closed")
        service.close()  # still idempotent

    def test_cli_extreme_now_and_pagination(self):
        out, err = io.StringIO(), io.StringIO()
        code = main(["--root", str(self.root), "--now",
                     "9999-12-31T00:00:00Z", "capabilities"],
                    stdin=io.BytesIO(), stdout=out, stderr=err)
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(err.getvalue())["refusal"]["reason"],
                         "timestamp_out_of_range")
        service = self.service()
        ids = [service.admit(ALICE, observe(f"cp-{n}"))["task"]["task_id"]
               for n in range(2)]
        service.close()

        def cli(*args):
            out, err = io.StringIO(), io.StringIO()
            code = main(["--root", str(self.root), "--engine", "fake",
                         "--now", "2026-12-17T10:00:00Z", *args],
                        stdin=io.BytesIO(), stdout=out, stderr=err)
            return code, out.getvalue(), err.getvalue()

        code, out, _ = cli("queue", "--principal", "alice", "--scopes",
                           "read", "--limit", "1")
        self.assertEqual(json.loads(out)["queue"][0]["task_id"], ids[0])
        code, out, _ = cli("queue", "--principal", "alice", "--scopes",
                           "read", "--limit", "1", "--after", ids[0])
        self.assertEqual(json.loads(out)["queue"][0]["task_id"], ids[1])
        code, out, _ = cli("audit", "--principal", "alice", "--scopes",
                           "read", "--limit", "1")
        event = json.loads(out)["audit"][0]["event_id"]
        code, out, _ = cli("audit", "--principal", "alice", "--scopes",
                           "read", "--limit", "1", "--after", event)
        self.assertNotEqual(json.loads(out)["audit"][0]["event_id"], event)
