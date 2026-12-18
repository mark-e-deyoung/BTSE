"""L0 kernel tests: scopes, idempotency, retention, cancel, crash boundaries.

Logic only.  The fake engines here are in-process test doubles that return
generated records; they prove nothing about libtorrent or any network.
"""

import json
import socket
import sqlite3
import unittest
from unittest import mock

from btse import Principal, task_identity
from btse.contracts import format_timestamp
from tests.support import (INFOHASH, OBSERVER, OTHER_INFOHASH, OWNER, START,
                           KernelCase, acquire_request, artifact, observation,
                           observe_request, vantage)
from datetime import timedelta


class Admission(KernelCase):
    def test_content_addressed_clamped_and_omitted_vantage(self):
        kernel = self.kernel()
        result = kernel.admit(OWNER, observe_request(
            vantage_id=..., budget_seconds=600), request_id="req-1")
        task = result["task"]
        self.assertEqual(task["task_id"], task_identity(
            "observe", INFOHASH, "vantage-a", "key-1"))
        self.assertEqual(task["spec"], {"budget_seconds": 60,
                                        "requested_budget_seconds": 600,
                                        "want_metadata": False})
        self.assertEqual((task["state"], task["vantage_epoch"]), ("QUEUED", 1))

    def test_idempotent_same_spec_conflict_on_different(self):
        kernel = self.kernel()
        first = kernel.admit(OWNER, observe_request())["task"]
        again = kernel.admit(OWNER, observe_request())
        self.assertTrue(again["idempotent"])
        self.assertEqual(again["task"]["task_id"], first["task_id"])
        # A magnet spelling of the same meaning is the same task.
        magnet = kernel.admit(OWNER, observe_request(
            infohash=..., magnet=f"magnet:?xt=urn:btih:{INFOHASH}&tr=generated"))
        self.assertTrue(magnet["idempotent"])
        self.assertEqual(magnet["discarded_magnet_hints"], ["tr"])
        for changed in (observe_request(budget_seconds=31),
                        observe_request(infohash=OTHER_INFOHASH),
                        acquire_request("key-1")):
            with self.subTest(changed=changed["schema"]):
                self.assertRefusal("CONFLICT", kernel.admit, OWNER, changed)

    def test_scopes_are_separate_and_audited(self):
        kernel = self.kernel()
        task = kernel.admit(OBSERVER, observe_request(),
                            request_id="req-obs")["task"]
        self.assertRefusal("SCOPE_DENIED", kernel.admit, OBSERVER,
                           acquire_request())
        self.assertRefusal("SCOPE_DENIED", kernel.cancel, OBSERVER,
                           task["task_id"])
        self.assertRefusal("SCOPE_DENIED", kernel.get_task,
                           Principal("nobody", set()), task["task_id"])
        events = kernel.audit_events(OWNER)
        self.assertTrue(any(e["principal"] == "observer"
                            and e["scope"] == "observe"
                            and e["request_id"] == "req-obs" for e in events))
        self.assertTrue(any(e["outcome"] == "SCOPE_DENIED" for e in events))
        # Infohashes are private data and stay out of the audit table.
        self.assertNotIn(INFOHASH, json.dumps(events))

    def test_vantage_preflight_fails_closed_with_no_sockets(self):
        cases = {
            "vantage_absent": ([], observe_request()),
            "vantage_expired": ([vantage(
                valid_until=format_timestamp(START))], observe_request()),
            "attestation_stale": ([vantage(attestation={
                "checked_at": format_timestamp(START - timedelta(hours=2))})],
                observe_request()),
            "attestation_failed": ([vantage(attestation={"ok": False})],
                                   observe_request()),
            "protocol_not_admitted": ([vantage(protocols={"dht_udp": False})],
                                      observe_request()),
        }
        for reason, (vantages, request) in cases.items():
            with self.subTest(reason=reason):
                self.db = self.db.with_name(f"{reason}.sqlite3")
                kernel = self.kernel(vantages=vantages)
                with mock.patch.object(socket, "socket",
                                       side_effect=AssertionError("socket opened")):
                    refusal = self.assertRefusal(
                        "POLICY_BLOCKED", kernel.admit, OWNER, request)
                self.assertEqual(refusal.reason, reason)

    def test_epoch_mismatch_blocks_instead_of_rerouting(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        kernel.close()
        reopened = self.kernel(vantages=[vantage(epoch=2)])
        refusal = self.assertRefusal("POLICY_BLOCKED", reopened.claim,
                                     task["task_id"])
        self.assertEqual(refusal.reason, "vantage_epoch_mismatch")
        # Known not to have run: still QUEUED and cancellable, never UNKNOWN.
        self.assertEqual(reopened.get_task(OWNER, task["task_id"])["state"], "QUEUED")
        self.assertEqual(reopened.cancel(OWNER, task["task_id"])["state"], "CANCELLED")

    def test_active_capacity_and_vantage_concurrency(self):
        kernel = self.kernel(max_active_tasks=3)
        tasks = [kernel.admit(OWNER, observe_request(f"key-{i}"))["task"]
                 for i in range(3)]
        self.assertRefusal("CAPACITY_EXCEEDED", kernel.admit, OWNER,
                           observe_request("key-3"))
        kernel.claim(tasks[0]["task_id"])
        kernel.claim(tasks[1]["task_id"])
        self.assertRefusal("CAPACITY_EXCEEDED", kernel.claim, tasks[2]["task_id"])
        third = kernel.get_task(OWNER, tasks[2]["task_id"])
        self.assertEqual((third["state"], third["dispatching"]), ("QUEUED", False))


class Retention(KernelCase):
    def test_many_cancellations_do_not_brick_admission(self):
        """F4 regression: eight cancellations bricked the fixture service."""
        kernel = self.kernel(max_active_tasks=2)
        for i in range(25):
            task = kernel.admit(OWNER, observe_request(f"key-{i}"))["task"]
            kernel.cancel(OWNER, task["task_id"])
        stats = kernel.retention_stats()
        self.assertEqual((stats["active"], stats["tombstones"]), (0, 25))
        self.assertEqual(kernel.admit(OWNER, observe_request("key-new"))
                         ["task"]["state"], "QUEUED")

    def test_unknown_and_verified_tombstones_also_free_capacity(self):
        kernel = self.kernel(max_active_tasks=1)
        task = kernel.admit(OWNER, observe_request("key-u"))["task"]
        kernel.claim(task["task_id"])
        kernel.mark_unknown(task["task_id"], "generated_fault")
        task = kernel.admit(OWNER, observe_request("key-v"))["task"]
        kernel.claim(task["task_id"])
        kernel.complete(task["task_id"], observation(task))
        self.assertEqual(kernel.admit(OWNER, observe_request("key-w"))
                         ["task"]["state"], "QUEUED")

    def test_tombstone_retirement_is_explicit_and_acknowledged(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        self.assertRefusal("INVALID_TRANSITION", kernel.retire_tombstones,
                           [task["task_id"]], consumer_acknowledged=True)
        kernel.cancel(OWNER, task["task_id"])
        self.assertRefusal("INVALID_REQUEST", kernel.retire_tombstones,
                           [task["task_id"]], consumer_acknowledged=False)
        self.assertEqual(kernel.retire_tombstones(
            [task["task_id"]], consumer_acknowledged=True), 1)
        self.assertRefusal("NOT_FOUND", kernel.get_task, OWNER, task["task_id"])


class States(KernelCase):
    def test_busy_window_cancel_is_recorded_not_lost(self):
        """F10 regression: dispatch-transition cancel used to drop intent."""
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        kernel.begin_dispatch(task["task_id"])
        pending = kernel.cancel(OWNER, task["task_id"])
        self.assertTrue(pending["cancel_intent"])
        self.assertEqual(pending["state"], "QUEUED")
        self.assertEqual(kernel.finish_dispatch(task["task_id"])["state"],
                         "CANCELLED")

    def test_running_cancel_needs_worker_acknowledgement(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        kernel.claim(task["task_id"])
        pending = kernel.cancel(OWNER, task["task_id"])
        self.assertEqual((pending["state"], pending["cancel_intent"]),
                         ("RUNNING", True))
        self.assertEqual(kernel.acknowledge_cancel(task["task_id"])["state"],
                         "CANCELLED")
        self.assertEqual(kernel.cancel(OWNER, task["task_id"])["state"],
                         "CANCELLED")  # idempotent

    def test_cancel_intent_wins_over_late_completion(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        kernel.claim(task["task_id"])
        kernel.cancel(OWNER, task["task_id"])
        self.assertEqual(kernel.complete(task["task_id"],
                                         observation(task))["state"], "CANCELLED")

    def test_unknown_is_never_auto_retried(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        kernel.claim(task["task_id"])
        kernel.mark_unknown(task["task_id"], "vantage_lost")
        self.assertRefusal("INVALID_TRANSITION", kernel.claim, task["task_id"])
        self.assertRefusal("INVALID_TRANSITION", kernel.run_once, task["task_id"])
        again = kernel.admit(OWNER, observe_request())
        self.assertTrue(again["idempotent"])
        self.assertEqual(again["task"]["state"], "UNKNOWN")
        # A human asking again is a new key and a new task, by design.
        self.assertEqual(kernel.admit(OWNER, observe_request("key-2"))
                         ["task"]["state"], "QUEUED")

    def test_invalid_transitions_and_terminal_cancel(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        self.assertRefusal("INVALID_TRANSITION", kernel.complete,
                           task["task_id"], observation(task))
        kernel.claim(task["task_id"])
        kernel.complete(task["task_id"], observation(task))
        self.assertRefusal("TASK_TERMINAL", kernel.cancel, OWNER, task["task_id"])
        self.assertRefusal("NOT_FOUND", kernel.get_task, OWNER, "0" * 64)

    def test_refusing_engine_leaves_task_queued(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        with mock.patch.object(socket, "socket",
                               side_effect=AssertionError("socket opened")):
            self.assertRefusal("ENGINE_NOT_AVAILABLE", kernel.run_once,
                               task["task_id"])
        self.assertEqual(kernel.get_task(OWNER, task["task_id"])["state"], "QUEUED")

    def test_fake_engine_success_and_engine_error(self):
        class FakeEngine:
            def execute(self, task):
                return observation(task, "PEERS_SEEN")

        class BrokenEngine:
            def execute(self, task):
                raise RuntimeError("generated fault")

        kernel = self.kernel(engine=FakeEngine())
        task = kernel.admit(OWNER, observe_request())["task"]
        done = kernel.run_once(task["task_id"])
        self.assertEqual((done["state"], done["result_id"]), ("VERIFIED", "obs-1"))
        kernel.close()
        broken = self.kernel(engine=BrokenEngine())
        task = broken.admit(OWNER, observe_request("key-2"))["task"]
        with self.assertRaises(RuntimeError):
            broken.run_once(task["task_id"])
        self.assertEqual(broken.get_task(OWNER, task["task_id"])["state"], "UNKNOWN")

    def test_result_must_bind_the_task_and_its_intent(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        kernel.claim(task["task_id"])
        self.assertRefusal("INVALID_REQUEST", kernel.complete, task["task_id"],
                           observation(task, infohash=OTHER_INFOHASH))
        # Metadata was not requested; the probe may not quietly do more work.
        self.assertRefusal("INVALID_REQUEST", kernel.complete, task["task_id"],
                           observation(task, "METADATA_VERIFIED"))
        self.assertEqual(kernel.get_task(OWNER, task["task_id"])["state"], "RUNNING")

    def test_observation_read_labels_staleness(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        kernel.claim(task["task_id"])
        kernel.complete(task["task_id"], observation(task, expires_minutes=10))
        self.assertEqual(kernel.get_task(OWNER, task["task_id"])["freshness"],
                         "CURRENT")
        self.clock.advance(minutes=11)
        read = kernel.get_task(OWNER, task["task_id"])
        self.assertEqual(read["freshness"], "STALE")
        self.assertEqual(read["result"]["evidence_level"], "EMPTY_SAMPLE")


class Acquisition(KernelCase):
    def test_verified_observation_then_artifact(self):
        kernel = self.kernel()
        self.verified_observation(kernel)
        task = kernel.admit(OWNER, acquire_request(
            acknowledge_metadata_fetch=False, observation_id="obs-1"))["task"]
        kernel.claim(task["task_id"])
        done = kernel.complete(task["task_id"], artifact(task))
        self.assertEqual(done["state"], "VERIFIED")
        self.assertIsNone(kernel.get_task(OWNER, task["task_id"])
                          ["result"]["consumer_ack"])

    def test_weaker_stale_and_oversize_bases_refused(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request("key-empty"))["task"]
        kernel.claim(task["task_id"])
        kernel.complete(task["task_id"], observation(task))  # EMPTY_SAMPLE
        self.assertRefusal("OBSERVATION_NOT_VERIFIED", kernel.admit, OWNER,
                           acquire_request(acknowledge_metadata_fetch=False,
                                           observation_id="obs-1"))
        self.assertRefusal("OBSERVATION_NOT_VERIFIED", kernel.admit, OWNER,
                           acquire_request("key-2", acknowledge_metadata_fetch=False,
                                           observation_id="obs-absent"))

        kernel.close()
        self.db = self.db.with_name("stale.sqlite3")
        kernel = self.kernel()
        self.verified_observation(kernel, expires_minutes=10)
        self.clock.advance(minutes=11)
        refusal = self.assertRefusal(
            "OBSERVATION_NOT_VERIFIED", kernel.admit, OWNER,
            acquire_request(acknowledge_metadata_fetch=False,
                            observation_id="obs-1"))
        self.assertEqual(refusal.reason, "observation_stale")

        kernel.close()
        self.db = self.db.with_name("oversize.sqlite3")
        self.clock.now = START
        kernel = self.kernel()
        self.verified_observation(kernel, files=[
            {"index": 0, "size_bytes": 10_001, "display_name": "generated.bin"}])
        self.assertRefusal("MANIFEST_POLICY_EXCEEDED", kernel.admit, OWNER,
                           acquire_request(acknowledge_metadata_fetch=False,
                                           observation_id="obs-1"))
        self.assertRefusal("INVALID_REQUEST", kernel.admit, OWNER,
                           acquire_request("key-pin",
                                           acknowledge_metadata_fetch=False,
                                           observation_id="obs-1",
                                           expected_manifest_sha256="0" * 64))


class CrashBoundaries(KernelCase):
    def test_torn_admission_quarantined_and_service_starts(self):
        """F5 regression: one torn enrollment could prevent service start."""
        kernel = self.kernel()
        torn = kernel.admit(OWNER, observe_request("key-torn"))["task"]
        sound = kernel.admit(OWNER, observe_request("key-sound"))["task"]
        kernel.close()
        with sqlite3.connect(self.db) as db:  # fault injection, generated row
            db.execute("UPDATE tasks SET spec_json = ? WHERE task_id = ?",
                       ('{"budget_seconds": 999', torn["task_id"]))
        reopened = self.kernel()  # starts
        self.assertEqual(len(reopened.quarantined()), 1)
        self.assertEqual(reopened.get_task(OWNER, sound["task_id"])["state"],
                         "QUEUED")
        self.assertRefusal("NOT_FOUND", reopened.get_task, OWNER, torn["task_id"])
        # And admission still works, including under the torn task's key.
        self.assertEqual(reopened.admit(OWNER, observe_request("key-torn"))
                         ["task"]["state"], "QUEUED")

    def test_spec_digest_tamper_is_quarantined(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        kernel.close()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE tasks SET spec_json = ? WHERE task_id = ?",
                       (json.dumps({"budget_seconds": 60,
                                    "requested_budget_seconds": 60,
                                    "want_metadata": True}), task["task_id"]))
        reopened = self.kernel()
        self.assertEqual([q["reason"] for q in reopened.quarantined()],
                         ["torn_spec_digest"])

    def test_running_becomes_unknown_dispatch_resumes_cancel_honoured(self):
        kernel = self.kernel()
        running = kernel.admit(OWNER, observe_request("key-r"))["task"]
        dispatching = kernel.admit(OWNER, observe_request("key-d"))["task"]
        cancelling = kernel.admit(OWNER, observe_request("key-c"))["task"]
        kernel.claim(running["task_id"])
        kernel.begin_dispatch(dispatching["task_id"])
        kernel.begin_dispatch(cancelling["task_id"])
        kernel.cancel(OWNER, cancelling["task_id"])
        kernel.close()  # crash boundary: no orderly worker shutdown exists

        reopened = self.kernel()
        lost = reopened.get_task(OWNER, running["task_id"])
        self.assertEqual((lost["state"], lost["cause"]),
                         ("UNKNOWN", "crash_recovery"))
        resumed = reopened.get_task(OWNER, dispatching["task_id"])
        self.assertEqual((resumed["state"], resumed["dispatching"]),
                         ("QUEUED", False))
        self.assertEqual(reopened.get_task(OWNER, cancelling["task_id"])["state"],
                         "CANCELLED")
        self.assertRefusal("INVALID_TRANSITION", reopened.claim,
                           running["task_id"])

    def test_wal_mode(self):
        kernel = self.kernel()
        kernel.admit(OWNER, observe_request())
        kernel.close()
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "wal")


if __name__ == "__main__":
    unittest.main()
