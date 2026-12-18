"""Crash-boundary matrix at L0: close/reopen and torn-store fault injection.

Closing a service is not a power cut; SQLite WAL durability under SIGKILL /
disk failure is NOT_RUN here (see README).  What is tested is that every
recorded boundary state recovers to the documented state on the next start.
"""

import sqlite3
from datetime import datetime, timezone

from btse_s1 import LocalService, synthetic_vantage
from tests.helpers import ALICE, ALPHA, T0, ServiceCase, acquire, observe


class CrashBoundaries(ServiceCase):
    def test_queued_and_sequence_survive_restart(self):
        service = self.service()
        ids = [service.admit(ALICE, observe(f"cr-{n}"))["task"]["task_id"]
               for n in range(3)]
        service = self.reopen(service)
        self.assertEqual([r["task_id"] for r in service.queue(ALICE)], ids)
        self.assertEqual(service.run_next()["task_id"], ids[0])

    def test_dispatching_resumes_queued(self):
        service = self.service()
        task = service.admit(ALICE, observe("cr-dispatch"))["task"]
        service._kernel.begin_dispatch(task["task_id"])  # operator white box
        service = self.reopen(service)
        row = service.queue(ALICE)[0]
        self.assertEqual((row["state"], row["dispatching"]), ("QUEUED", False))
        self.assertEqual(service.run_next()["state"], "VERIFIED")

    def test_queued_cancel_intent_honoured_on_restart(self):
        service = self.service()
        task = service.admit(ALICE, observe("cr-cancel"))["task"]
        service._kernel.begin_dispatch(task["task_id"])
        service.cancel(ALICE, task["task_id"])  # intent in the busy window
        service = self.reopen(service)
        self.assertEqual(service.read(ALICE, task["task_id"])["state"], "CANCELLED")
        self.assertIsNone(service.run_next())

    def test_running_becomes_unknown_with_or_without_cancel(self):
        for cancel in (False, True):
            with self.subTest(cancel=cancel):
                service = self.service()
                task = service.admit(ALICE, observe(f"cr-run-{cancel}"))["task"]
                service._kernel.claim(task["task_id"])
                if cancel:
                    service.cancel(ALICE, task["task_id"])
                service = self.reopen(service)
                read = service.read(ALICE, task["task_id"])
                # Cancellation of running work cannot be proved after a crash.
                self.assertEqual((read["state"], read["cause"]),
                                 ("UNKNOWN", "crash_recovery"))
                self.assertIsNone(service.run_next())  # never auto-retried
                service.close()
                import shutil
                shutil.rmtree(self.root)

    def test_terminal_tombstone_and_idempotency_survive(self):
        service = self.service()
        task = service.admit(ALICE, observe("cr-term", want_metadata=True))["task"]
        service.run_next()
        service = self.reopen(service)
        again = service.admit(ALICE, observe("cr-term", want_metadata=True))
        self.assertTrue(again["idempotent"])
        self.assertEqual(again["task"]["state"], "VERIFIED")
        self.assertEqual(service.read(ALICE, task["task_id"])["result"]
                         ["evidence_level"], "METADATA_VERIFIED")

    def test_orphan_descriptor_is_harmless(self):
        # Descriptor stored, admission then refused (capacity): the orphan
        # descriptor remains and the same fixture admits cleanly later.
        service = self.service(descriptors=[], max_active_tasks=1)
        first = service.admit(ALICE, observe("cr-o1"), descriptor=ALPHA)["task"]
        other = {**ALPHA, "fixture_id": "fixture-orphan", "piece_length": 512}
        from btse_s1 import descriptor_infohash
        request = observe("cr-o2", infohash=descriptor_infohash(other))
        self.assertRefusal("CAPACITY_EXCEEDED", service.admit, ALICE, request,
                           descriptor=other)
        service.cancel(ALICE, first["task_id"])
        service = self.reopen(service, descriptors=[])
        self.assertEqual(service.admit(ALICE, request)["task"]["state"], "QUEUED")

    def test_torn_row_quarantined_sound_task_and_queue_resume(self):
        service = self.service()
        sound = service.admit(ALICE, observe("cr-sound"))["task"]
        torn = service.admit(ALICE, observe("cr-torn"))["task"]
        service.close()
        db = sqlite3.connect(self.root / "btse.sqlite3")
        db.execute("UPDATE tasks SET spec_json = '{\"bogus\": 1}'"
                   " WHERE task_id = ?", (torn["task_id"],))
        db.commit()
        db.close()
        service = self.service()
        self.assertEqual([r["task_id"] for r in service.queue(ALICE)],
                         [sound["task_id"]])  # queue row cascaded away
        self.assertEqual(service.run_next()["state"], "VERIFIED")
        self.assertEqual(service.retention_stats()["quarantined"], 1)

    def test_invalid_utf8_store_refused_cleanly_not_deleted(self):
        service = self.service()
        service.admit(ALICE, observe("cr-utf8"))
        service.close()
        db = sqlite3.connect(self.root / "btse.sqlite3")
        db.execute("UPDATE tasks SET cause = CAST(x'fffe' AS TEXT)")
        db.commit()
        db.close()
        refusal = self.assertRefusal("INVALID_REQUEST", self.service)
        self.assertEqual(refusal.reason, "store_text_not_utf8")
        self.assertTrue((self.root / "btse.sqlite3").exists())

    def test_wildly_wrong_clock_refused_at_construction(self):
        for moment in (datetime(9999, 1, 1, tzinfo=timezone.utc),
                       datetime(1, 1, 1, tzinfo=timezone.utc),
                       datetime(2026, 1, 1)):  # naive
            with self.subTest(moment=moment):
                self.assertRefusal(
                    "INVALID_REQUEST", LocalService, self.root,
                    vantages=[synthetic_vantage(T0)], clock=lambda m=moment: m)

    def test_clock_going_wrong_mid_service_refuses(self):
        service = self.service()
        self.clock.now = datetime(9999, 1, 1, tzinfo=timezone.utc)
        refusal = self.assertRefusal("INVALID_REQUEST", service.admit, ALICE,
                                     observe("cr-clock"))
        self.assertEqual(refusal.reason, "timestamp_out_of_range")

    def test_root_must_be_dedicated_private(self):
        shared = self.root.parent / "shared"
        shared.mkdir(mode=0o755)
        shared.chmod(0o755)
        self.assertRefusal("INVALID_REQUEST", LocalService, shared,
                           vantages=[synthetic_vantage(T0)], clock=self.clock)
        service = self.service()
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        service.close()

    def test_expired_vantage_blocks_dispatch_task_stays_queued(self):
        service = self.service()
        task = service.admit(ALICE, observe("cr-exp"))["task"]
        self.clock.advance(days=8)  # past validity; attestation also stale
        self.assertRefusal("POLICY_BLOCKED", service.run_next)
        self.assertEqual(service.read(ALICE, task["task_id"])["state"], "QUEUED")
        self.assertEqual(service.cancel(ALICE, task["task_id"])["state"],
                         "CANCELLED")  # local state never bricked

    def test_acquire_acknowledge_path_fake_and_restart(self):
        service = self.service()
        task = service.admit(ALICE, acquire("cr-acq"))["task"]
        service = self.reopen(service)
        self.assertEqual(service.run_next()["state"], "VERIFIED")
        self.assertTrue(service.read(ALICE, task["task_id"])["result"]
                        ["artifact_id"].startswith("fake-"))
