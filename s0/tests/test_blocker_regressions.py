"""L0 regressions for the independent review's blockers B1-B5.

Each case reproduces a probe the reviewer ran against the original kernel:
engine-asserted expiry/time, incoherent evidence, unbound acquisition
basis, dispatch without re-preflight, and engine failure windows.  Logic
only, generated values, in-process doubles; no network claim, and passing
here does not clear the review's HOLD -- that needs an independent re-probe.
"""

import json
import unittest
from datetime import timedelta
from pathlib import Path

from btse import Refusal, validate_observation
from btse.contracts import format_timestamp
from tests.support import (FILES, OWNER, START, KernelCase, acquire_request,
                           artifact, observation, observe_request, vantage)


def running_probe(kernel, key="key-1", **request):
    task = kernel.admit(OWNER, observe_request(key, **request))["task"]
    kernel.claim(task["task_id"])
    return task


class B1TimeAndExpiry(KernelCase):
    def test_b1_kernel_stamps_policy_expiry_not_engine_expiry(self):
        kernel = self.kernel()
        task = running_probe(kernel)
        # The reviewer's decade: a 10-year engine-asserted expiry.
        record = observation(task, expires_at=format_timestamp(
            START + timedelta(days=3650)))
        kernel.complete(task["task_id"], record)
        read = kernel.get_task(OWNER, task["task_id"])
        # Finished START+5s, kernel policy TTL 600s, whatever arrived.
        self.assertEqual(read["result"]["expires_at"], format_timestamp(
            START + timedelta(seconds=605)))
        self.assertEqual(read["freshness"], "CURRENT")
        self.clock.advance(minutes=11)
        self.assertEqual(kernel.get_task(OWNER, task["task_id"])["freshness"],
                         "STALE")

    def test_b1_future_dated_and_predating_observations_refused(self):
        kernel = self.kernel()
        task = running_probe(kernel)
        future = observation(
            task,
            started_at=format_timestamp(START + timedelta(days=30)),
            finished_at=format_timestamp(START + timedelta(days=30, seconds=5)),
            expires_at=format_timestamp(START + timedelta(days=3650)))
        refusal = self.assertRefusal("INVALID_REQUEST", kernel.complete,
                                     task["task_id"], future)
        self.assertEqual(refusal.reason, "observation_future_dated")
        predating = observation(
            task,
            started_at=format_timestamp(START - timedelta(days=1)),
            finished_at=format_timestamp(START - timedelta(days=1) +
                                         timedelta(seconds=5)),
            expires_at=format_timestamp(START + timedelta(minutes=10)))
        refusal = self.assertRefusal("INVALID_REQUEST", kernel.complete,
                                     task["task_id"], predating)
        self.assertEqual(refusal.reason, "observation_predates_task")
        self.assertEqual(kernel.get_task(OWNER, task["task_id"])["state"],
                         "RUNNING")

    def test_b1_elapsed_over_budget_and_times_disagreeing_refused(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]  # 30s budget
        cases = {
            # The reviewer's elapsed_seconds=86400 on a 30-second budget.
            "elapsed_a_day": observation(task, elapsed_seconds=86_400),
            # Duration and elapsed agree with each other, not the budget.
            "ran_past_budget": observation(
                task, elapsed_seconds=36,
                finished_at=format_timestamp(START + timedelta(seconds=36))),
            # Elapsed inside the budget, timestamps saying otherwise.
            "times_disagree": observation(task, elapsed_seconds=20),
        }
        for name, record in cases.items():
            with self.subTest(name=name):
                self.assertRefusal("INVALID_REQUEST", validate_observation, record)
        # Teardown slack and second-precision rounding still pass.
        validate_observation(observation(
            task, elapsed_seconds=34.5,
            finished_at=format_timestamp(START + timedelta(seconds=35))))


class B2EvidenceCoherence(KernelCase):
    def test_b2_incoherent_evidence_matrix_refused(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        cases = {
            "empty_with_contacted_peers_and_bep9": observation(
                task, "EMPTY_SAMPLE",
                methods=["dht_get_peers", "bep9_metadata"],
                work={"peers_contacted": 5}),
            "empty_with_bep9_method": observation(
                task, "EMPTY_SAMPLE",
                methods=["dht_get_peers", "bep9_metadata"]),
            "peers_seen_no_methods_no_queries": observation(
                task, "PEERS_SEEN", methods=[], work={"dht_queries": 0}),
            "peers_seen_no_queries": observation(
                task, "PEERS_SEEN", work={"dht_queries": 0}),
            "peers_seen_contacted": observation(
                task, "PEERS_SEEN", work={"peers_contacted": 1}),
            "metadata_without_dht_or_peers": observation(
                task, "METADATA_VERIFIED", methods=["bep9_metadata"],
                work={"dht_queries": 0, "peers_returned": 0,
                      "peers_contacted": 9},
                peers={"ipv4_count": 0, "ipv6_count": 0}),
            "metadata_contacted_more_than_returned": observation(
                task, "METADATA_VERIFIED", work={"peers_contacted": 4}),
            "timeout_no_methods_no_work": observation(
                task, "TIMEOUT_UNKNOWN", methods=[],
                work={"dht_queries": 0, "peers_returned": 0,
                      "peers_contacted": 0, "bytes_in": 0, "bytes_out": 0},
                reason_code="probe_timeout"),
            "timeout_no_queries": observation(
                task, "TIMEOUT_UNKNOWN", work={"dht_queries": 0},
                reason_code="probe_timeout"),
            "timeout_bep9_without_contact": observation(
                task, "TIMEOUT_UNKNOWN",
                methods=["dht_get_peers", "bep9_metadata"],
                reason_code="probe_timeout"),
            "timeout_contact_without_bep9": observation(
                task, "TIMEOUT_UNKNOWN",
                work={"peers_returned": 3, "peers_contacted": 1},
                peers={"ipv4_count": 3, "ipv6_count": 0},
                reason_code="probe_timeout"),
        }
        for name, record in cases.items():
            with self.subTest(name=name):
                self.assertRefusal("INVALID_REQUEST", validate_observation, record)
        # Honest timeouts, with and without a BEP9 attempt, still validate.
        validate_observation(observation(task, "TIMEOUT_UNKNOWN",
                                         reason_code="probe_timeout"))
        validate_observation(observation(
            task, "TIMEOUT_UNKNOWN",
            methods=["dht_get_peers", "bep9_metadata"],
            work={"peers_returned": 3, "peers_contacted": 1},
            peers={"ipv4_count": 3, "ipv6_count": 0},
            reason_code="probe_timeout"))

    def test_b2_schema_methods_empty_exactly_when_policy_blocked(self):
        schema = json.loads((Path(__file__).resolve().parent.parent / "schemas"
                             / "btse-live-observation-v1.schema.json").read_text())
        conditional = schema["allOf"][1]
        self.assertEqual(conditional["then"]["properties"]["methods"],
                         {"maxItems": 0})
        self.assertEqual(conditional["else"]["properties"]["methods"],
                         {"minItems": 1})

    def test_b2_bep9_beyond_intent_and_policy_blocked_not_completable(self):
        kernel = self.kernel()
        task = running_probe(kernel)  # want_metadata defaults False
        # BEP9 work the probe was not asked for, below METADATA_VERIFIED.
        sneaky = observation(
            task, "TIMEOUT_UNKNOWN",
            methods=["dht_get_peers", "bep9_metadata"],
            work={"peers_returned": 3, "peers_contacted": 1},
            peers={"ipv4_count": 3, "ipv6_count": 0},
            reason_code="probe_timeout")
        refusal = self.assertRefusal("INVALID_REQUEST", kernel.complete,
                                     task["task_id"], sneaky)
        self.assertEqual(refusal.reason, "evidence_beyond_intent")
        # Preflight refuses blocked work earlier; an engine may not complete
        # a successfully claimed task as POLICY_BLOCKED.
        refusal = self.assertRefusal(
            "INVALID_REQUEST", kernel.complete, task["task_id"],
            observation(task, "POLICY_BLOCKED"))
        self.assertEqual(refusal.reason, "policy_blocked_not_engine_result")
        self.assertEqual(kernel.get_task(OWNER, task["task_id"])["state"],
                         "RUNNING")


class B3BasisBinding(KernelCase):
    def test_b3_epoch_one_observation_cannot_ground_epoch_two(self):
        kernel = self.kernel()
        self.verified_observation(kernel)
        kernel.close()
        reopened = self.kernel(vantages=[vantage(epoch=2)])
        refusal = self.assertRefusal(
            "OBSERVATION_NOT_VERIFIED", reopened.admit, OWNER,
            acquire_request(acknowledge_metadata_fetch=False,
                            observation_id="obs-1"))
        self.assertEqual(refusal.reason, "observation_epoch_mismatch")

    def test_b3_artifact_must_equal_basis_without_a_caller_pin(self):
        kernel = self.kernel()
        self.verified_observation(kernel)
        task = kernel.admit(OWNER, acquire_request(
            acknowledge_metadata_fetch=False, observation_id="obs-1"))["task"]
        kernel.claim(task["task_id"])
        changed_files = [dict(FILES[0], size_bytes=1001),
                         dict(FILES[1], size_bytes=499)]
        cases = {
            "manifest_differs": artifact(task, manifest_sha256="0" * 64),
            "files_differ_same_total": artifact(task, files=changed_files),
            "geometry_differs": artifact(task, verification={
                "method": "sha1_pieces+sha256_files",
                "piece_count": 3, "pieces_verified": 3}),
        }
        for name, record in cases.items():
            with self.subTest(name=name):
                refusal = self.assertRefusal("INVALID_REQUEST", kernel.complete,
                                             task["task_id"], record)
                self.assertEqual(refusal.reason, "artifact_basis_mismatch")
        self.assertEqual(kernel.get_task(OWNER, task["task_id"])["state"],
                         "RUNNING")
        self.assertEqual(kernel.complete(task["task_id"],
                                         artifact(task))["state"], "VERIFIED")


class B4DispatchRepreflight(KernelCase):
    def test_b4_expired_vantage_cannot_finish_dispatch(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        kernel.begin_dispatch(task["task_id"])
        self.clock.advance(days=3)  # vantage expired, attestation stale
        refusal = self.assertRefusal("POLICY_BLOCKED", kernel.finish_dispatch,
                                     task["task_id"])
        self.assertEqual(refusal.reason, "vantage_expired")
        read = kernel.get_task(OWNER, task["task_id"])
        self.assertEqual((read["state"], read["dispatching"]), ("QUEUED", False))
        self.assertTrue(any(e["action"] == "finish_dispatch"
                            and e["outcome"] == "POLICY_BLOCKED"
                            for e in kernel.audit_events(OWNER)))

    def test_b4_acquisition_requires_dht(self):
        kernel = self.kernel(vantages=[vantage(protocols={"dht_udp": False})])
        refusal = self.assertRefusal("POLICY_BLOCKED", kernel.admit, OWNER,
                                     acquire_request())
        self.assertEqual(refusal.reason, "protocol_not_admitted")


class B5EngineFailureWindows(KernelCase):
    def test_b5_invalid_or_mismatched_engine_record_becomes_unknown(self):
        class InvalidEngine:
            def execute(self, task):
                return {"bogus": 1}

        class MismatchedEngine:
            def execute(self, task):
                return observation(task, vantage_epoch=2)

        for name, engine, code in (("invalid", InvalidEngine(), "UNKNOWN_FIELD"),
                                   ("mismatched", MismatchedEngine(),
                                    "INVALID_REQUEST")):
            with self.subTest(name=name):
                self.db = self.db.with_name(f"{name}.sqlite3")
                kernel = self.kernel(engine=engine)
                task = kernel.admit(OWNER, observe_request())["task"]
                self.assertRefusal(code, kernel.run_once,
                                   task["task_id"])
                read = kernel.get_task(OWNER, task["task_id"])
                self.assertEqual((read["state"], read["cause"]),
                                 ("UNKNOWN", "engine_record_invalid"))

    def test_b5_untrusted_engine_not_available_is_not_requeued(self):
        acted = []

        class SideEffectEngine:
            def execute(self, task):
                acted.append(task["task_id"])  # work may have happened
                raise Refusal("ENGINE_NOT_AVAILABLE", "claims_no_side_effect")

        kernel = self.kernel(engine=SideEffectEngine())
        task = kernel.admit(OWNER, observe_request())["task"]
        self.assertRefusal("ENGINE_NOT_AVAILABLE", kernel.run_once,
                           task["task_id"])
        self.assertEqual(acted, [task["task_id"]])
        read = kernel.get_task(OWNER, task["task_id"])
        self.assertEqual((read["state"], read["cause"]),
                         ("UNKNOWN", "engine_refusal"))

    def test_b5_cancel_during_refusing_engine_resolves(self):
        kernel = self.kernel()  # the S0 refusing engine
        task = kernel.admit(OWNER, observe_request())["task"]
        refusing = kernel._engine.execute

        def cancel_then_refuse(dispatched):
            # Simulate the concurrent caller the lock-free execute window
            # allows: cancel lands, then the refusing engine refuses.
            kernel.cancel(OWNER, task["task_id"])
            return refusing(dispatched)

        kernel._engine.execute = cancel_then_refuse
        self.assertRefusal("ENGINE_NOT_AVAILABLE", kernel.run_once,
                           task["task_id"])
        read = kernel.get_task(OWNER, task["task_id"])
        self.assertEqual((read["state"], read["cause"]),
                         ("CANCELLED", "cancel_requested"))


if __name__ == "__main__":
    unittest.main()
