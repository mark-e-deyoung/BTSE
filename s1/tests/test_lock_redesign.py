"""Lock-redesign regression tests (Stage A, L0).

The S1 service lock must not be held across the engine call.  All
synchronisation here is deterministic: a blocking fake engine gated on
``threading.Event``s via the existing ``on_execute`` seam -- no sleeps
as synchronisation (one bounded join is used only to assert that
``close()`` has *not* returned yet, a negative assertion).

Failing-first record: on the pre-fix tree,
``test_lock_not_held_across_engine`` FAILS -- the second thread's
``queue()`` and ``cancel()`` cannot complete while the engine blocks,
because ``run_next`` holds ``Service._lock`` across ``run_once``.
"""

import threading

from btse_s1 import Refusal
from tests.helpers import ALICE, ServiceCase, observe


class Gate:
    """An on_execute seam that blocks the engine until released."""

    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()
        self.calls = []

    def __call__(self, task):
        self.calls.append(task["task_id"])
        self.entered.set()
        if not self.release.wait(timeout=30):
            raise RuntimeError("test gate was never released")


def spawn(fn):
    box = {}

    def run():
        try:
            box["value"] = fn()
        except BaseException as exc:  # captured, asserted by the test
            box["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, box


def call_with_timeout(fn, seconds=5):
    thread, box = spawn(fn)
    thread.join(seconds)
    return not thread.is_alive(), box


class LockRedesign(ServiceCase):
    def test_lock_not_held_across_engine(self):
        gate = Gate()
        service = self.service(on_execute=gate)
        first = service.admit(ALICE, observe("lk-1"))["task"]
        second = service.admit(ALICE, observe("lk-2"))["task"]
        worker, box = spawn(service.run_next)
        self.assertTrue(gate.entered.wait(10))
        # While the engine is blocked, another thread's read and a cancel
        # of a *different* task must complete.  On the pre-fix tree both
        # block behind run_next's lock and this test fails.
        done, qbox = call_with_timeout(lambda: service.queue(ALICE))
        if not done:
            gate.release.set()
            worker.join(10)
            self.fail("queue() blocked behind the engine call: the S1 "
                      "lock is held across run_once")
        self.assertEqual([r["task_id"] for r in qbox["value"]],
                         [first["task_id"], second["task_id"]])
        done, cbox = call_with_timeout(
            lambda: service.cancel(ALICE, second["task_id"]))
        if not done:
            gate.release.set()
            worker.join(10)
            self.fail("cancel() blocked behind the engine call")
        self.assertEqual(cbox["value"]["state"], "CANCELLED")
        gate.release.set()
        worker.join(10)
        self.assertNotIn("error", box)
        self.assertEqual(box["value"]["task_id"], first["task_id"])
        self.assertEqual(box["value"]["state"], "VERIFIED")

    def test_cancel_during_engine_wins(self):
        gate = Gate()
        service = self.service(on_execute=gate)
        task = service.admit(ALICE, observe("lk-cancel"))["task"]
        worker, box = spawn(service.run_next)
        self.assertTrue(gate.entered.wait(10))
        cancelled = service.cancel(ALICE, task["task_id"])
        self.assertTrue(cancelled["cancel_intent"])
        gate.release.set()
        worker.join(10)
        self.assertNotIn("error", box)
        self.assertEqual(box["value"]["state"], "CANCELLED")
        read = service.read(ALICE, task["task_id"])
        self.assertEqual(read["state"], "CANCELLED")
        self.assertNotIn("result", read)
        self.assertIsNone(read["result_id"])
        actions = {(e["action"], e["outcome"])
                   for e in service.audit(ALICE, limit=100)}
        # The cancel was audited as it landed (intent recorded against a
        # RUNNING task); the CANCELLED outcome is the dispatch's result.
        self.assertIn(("cancel", "RUNNING"), actions)

    def test_crash_after_claim_before_commit_recovers_unknown(self):
        def crash(task):
            raise KeyboardInterrupt  # process dies mid-dispatch

        service = self.service(on_execute=crash)
        task = service.admit(ALICE, observe("lk-crash"))["task"]
        worker, box = spawn(service.run_next)
        worker.join(10)
        self.assertIsInstance(box.get("error"), KeyboardInterrupt)
        # Abandon the service without close(): a crash does not close.
        # A fresh service on the same store recovers the stranded
        # RUNNING task as UNKNOWN/crash_recovery, never VERIFIED,
        # never silently re-queued.
        recovered = self.service()
        read = recovered.read(ALICE, task["task_id"])
        self.assertEqual((read["state"], read["cause"]),
                         ("UNKNOWN", "crash_recovery"))
        self.assertNotIn("result", read)
        self.assertIsNone(read["result_id"])
        self.assertIsNone(recovered.run_next())

    def test_duplicate_and_late_completion_refused(self):
        gate = Gate()
        service = self.service(on_execute=gate)
        task = service.admit(ALICE, observe("lk-dupe"))["task"]
        worker, box = spawn(service.run_next)
        self.assertTrue(gate.entered.wait(10))
        # A second dispatch of the same head loses the claim race.
        with self.assertRaises(Refusal) as caught:
            service._kernel.run_once(task["task_id"])
        self.assertEqual(caught.exception.code, "INVALID_TRANSITION")
        gate.release.set()
        worker.join(10)
        self.assertEqual(box["value"]["state"], "VERIFIED")
        # Late completion / unknown-marking against a terminal task is
        # refused; exactly one result exists.
        with self.assertRaises(Refusal) as caught:
            service._kernel.complete(task["task_id"], {})
        self.assertEqual(caught.exception.code, "INVALID_TRANSITION")
        with self.assertRaises(Refusal) as caught:
            service._kernel.mark_unknown(task["task_id"], "late_attempt")
        self.assertEqual(caught.exception.code, "INVALID_TRANSITION")
        read = service.read(ALICE, task["task_id"])
        self.assertEqual(read["state"], "VERIFIED")
        self.assertIsNotNone(read["result_id"])
        self.assertEqual(service.retention_stats()["tombstones"], 1)

    def test_engine_exception_marks_unknown_no_retry(self):
        def explode(task):
            raise RuntimeError("engine boom")

        service = self.service(on_execute=explode)
        task = service.admit(ALICE, observe("lk-boom"))["task"]
        with self.assertRaises(RuntimeError):
            service.run_next()
        read = service.read(ALICE, task["task_id"])
        self.assertEqual((read["state"], read["cause"]),
                         ("UNKNOWN", "engine_error"))
        self.assertIsNone(service.run_next())  # never auto-retried

    def test_close_drains_inflight(self):
        gate = Gate()
        service = self.service(on_execute=gate)
        task = service.admit(ALICE, observe("lk-close"))["task"]
        worker, box = spawn(service.run_next)
        self.assertTrue(gate.entered.wait(10))
        closer, cbox = spawn(service.close)
        closer.join(0.5)  # negative assertion: close must not return yet
        self.assertTrue(closer.is_alive(),
                        "close() returned while a dispatch was in flight")
        # New operations refuse as soon as closing begins.
        refusal = self.assertRefusal("INVALID_REQUEST", service.admit,
                                     ALICE, observe("lk-late"))
        self.assertEqual(refusal.reason, "service_closed")
        gate.release.set()
        worker.join(10)
        closer.join(10)
        self.assertNotIn("error", box)
        self.assertNotIn("error", cbox)
        self.assertEqual(box["value"]["state"], "VERIFIED")
        self.assertRefusal("INVALID_REQUEST", service.read, ALICE,
                           task["task_id"])
        # The in-flight completion committed before close finished.
        reopened = self.service()
        self.assertEqual(reopened.read(ALICE, task["task_id"])["state"],
                         "VERIFIED")
