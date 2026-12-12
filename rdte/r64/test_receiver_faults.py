"""Independent contract/negative tests for Foundry receiver, source pinned in GHA."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from rdte.r64 import foundry_bridge as bridge

ROOT = None


class LocalClock:
    def __init__(self):
        self.ns = 0

    def __call__(self):
        return self.ns


class ReceiverNegativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if ROOT is None:
            raise RuntimeError("Need --foundry-root exact SHA")
        cls.ev, cls.tr = bridge.source(Path(ROOT))
        cls.contexts = bridge.graph_checked(bridge.contexts("testwork", "attempta"), cls.ev)

    def producer(self, role_index: int = 2, policy: dict | None = None):
        out: list[bytes] = []
        clock = LocalClock()
        policy = policy or {"heartbeat_interval_s": 1, "stale_after_s": 2,
                            "heartbeat_detail": "detailed",
                            "event_detail": "minimal", "log_level": "error"}
        emitter = self.ev.Emitter(self.contexts[role_index], policy,
                                  lambda s: out.append(s.encode()), clock)
        return emitter, out, clock

    def receiver(self):
        return self.tr.Trace(self.contexts, max_events=100)

    def test_exact_replay_never_refreshes_liveness(self):
        em, raw, clock = self.producer()
        em.event("started", "runtime_realization")
        clock.ns = 1_000_000_000
        self.assertTrue(em.heartbeat("runtime_realization"))
        tr = self.receiver()
        self.assertEqual(tr.ingest(raw[0], 10_000_000_000, delivery="live"), "ACCEPTED")
        self.assertEqual(tr.ingest(raw[1], 10_000_000_100, delivery="live"), "ACCEPTED")
        span = self.contexts[2]["span_id"]
        snapshot = {r["span_id"]: r for r in tr.project(10_000_000_120)["streams"]}[span]
        self.assertEqual(snapshot["heartbeat_freshness"], "RECENT")
        self.assertEqual(tr.ingest(raw[1], 20_000_000_000, delivery="live"), "DUPLICATE")
        after = {r["span_id"]: r for r in tr.project(20_000_000_001)["streams"]}[span]
        self.assertEqual(after["heartbeat_freshness"], "SUSPECT")
        self.assertIsNone(after["execution_outcome"])
        # A newly instantiated receiver reconstructing historical state is
        # replay-only: identical bytes must not generate a current worker pulse.
        replay = self.receiver()
        replay.ingest(raw[0], 20_000_000_000, delivery="replay")
        replay.ingest(raw[1], 20_000_000_100, delivery="replay")
        restored = {r["span_id"]: r for r in replay.project(20_000_000_200)["streams"]}[span]
        self.assertEqual(restored["heartbeat_freshness"], "UNKNOWN")
        self.assertIsNone(restored["heartbeat_age_ns"])

    def test_sequence_gap_reorder_repair_and_conflict(self):
        em, raw, clk = self.producer()
        em.event("started", "runtime_realization")
        em.event("phase_enter", "runtime_realization")
        em.event("evidence", "qualification", evidence_sha256="b" * 64)
        tr = self.receiver()
        self.assertEqual(tr.ingest(raw[1], 11, delivery="live"), "GAP")
        self.assertEqual(tr.project(11)["streams"][2]["continuity"], "GAP")
        self.assertEqual(tr.ingest(raw[0], 12, delivery="live"), "ACCEPTED")
        self.assertEqual(tr.ingest(raw[1], 13, delivery="live"), "ACCEPTED")
        self.assertEqual(tr.ingest(raw[2], 14, delivery="live"), "ACCEPTED")
        stream = tr.project(20)["streams"][2]
        self.assertEqual(stream["last_sequence"], 3)
        self.assertEqual(stream["continuity"], "CONTIGUOUS")
        self.assertEqual(tr.ingest(raw[2], 21, delivery="replay"), "DUPLICATE")
        altered = json.loads(raw[2])
        altered["reason_code"] = "resource"
        with self.assertRaisesRegex(self.ev.EventError, "sequence_conflict"):
            tr.ingest(json.dumps(altered).encode(), 22, delivery="live")
        self.assertEqual(tr.project(23)["streams"][2]["continuity"], "CONFLICT")

    def test_worker_and_observer_pulses_not_interchangeable(self):
        observer, obsraw, clock_a = self.producer(1)
        worker, workraw, clock_b = self.producer(2)
        observer.event("started", "runtime_realization")
        worker.event("started", "runtime_realization")
        self.assertTrue(observer.heartbeat("runtime_realization"))
        self.assertTrue(worker.heartbeat("runtime_realization"))
        self.assertEqual(json.loads(obsraw[-1])["event"], "observer_heartbeat")
        self.assertEqual(json.loads(workraw[-1])["event"], "worker_heartbeat")
        tr = self.receiver()
        for row in obsraw + workraw:
            tr.ingest(row, 10, delivery="live")
        streams = tr.project(20)["streams"]
        self.assertEqual(streams[0]["heartbeat_freshness"], "UNKNOWN")
        self.assertEqual(streams[1]["heartbeat_freshness"], "RECENT")
        self.assertEqual(streams[2]["heartbeat_freshness"], "RECENT")
        # A spoofed observer row cannot become a worker pulse.
        spoof = json.loads(obsraw[-1])
        spoof["event"] = "worker_heartbeat"
        with self.assertRaisesRegex(self.ev.EventError, "heartbeat_origin"):
            self.tr.decode(json.dumps(spoof).encode())

    def test_missing_heartbeat_is_suspect_not_failed(self):
        worker, raw, clock = self.producer()
        worker.event("started", "runtime_realization")
        worker.heartbeat("runtime_realization")
        tr = self.receiver()
        for i, row in enumerate(raw):
            tr.ingest(row, 1_000_000_000 + i * 10, delivery="live")
        later = tr.project(5_000_000_000)["streams"][2]
        self.assertEqual(later["heartbeat_freshness"], "SUSPECT")
        self.assertIsNone(later["execution_outcome"])
        self.assertIsNone(later["verification"])
        self.assertFalse(tr.project(5_000_000_000)["retry_authorized"])

    def test_mandatory_event_evidence_and_terminal_not_sampled(self):
        em, raw, clk = self.producer(policy={
            "log_level": "error", "event_detail": "minimal",
            "heartbeat_interval_s": 3600, "stale_after_s": 7200})
        em.event("started", "runtime_realization")
        self.assertFalse(em.log("runtime_realization", "debug", "observation"))
        self.assertFalse(em.sample("runtime_realization", "observation"))
        em.event("phase_enter", "runtime_realization")
        em.event("progress", "runtime_realization", evidence_sha256="b" * 64)
        em.event("evidence", "qualification", evidence_sha256="c" * 64)
        em.event("terminal", "qualification", outcome="failed", code="unexpected_error")
        kinds = [json.loads(row)["event"] for row in raw]
        self.assertEqual(kinds, ["started", "phase_enter", "progress", "evidence", "terminal"])
        self.assertTrue(sum(sum(json.loads(row)["suppressed_since_last_event"].values())
                            for row in raw) >= 2)

    def test_unknown_origin_and_false_authority_rejected(self):
        tr = self.receiver()
        em, raw, clk = self.producer()
        em.event("started", "runtime_realization")
        tampered = json.loads(raw[0])
        tampered["role"] = "control"
        with self.assertRaisesRegex(self.ev.EventError, "unbound_producer"):
            tr.ingest(json.dumps(tampered).encode(), 10, delivery="live")
        self.assertFalse(tr.project(10)["origin_attested"])
        self.assertFalse(tr.project(10)["admission_inferred"])
        self.assertFalse(tr.project(10)["effects_verified"])

    def test_bounded_sink_error_requires_reconciliation_no_implicit_retry(self):
        attempts = []
        def broken(line):
            attempts.append(line)
            raise OSError("private secret that must not reach receipt")
        em = self.ev.Emitter(self.contexts[2], {}, broken)
        with self.assertRaisesRegex(self.ev.EventError, "sink_failure_reconcile"):
            em.event("started", "runtime_realization")
        self.assertEqual(len(attempts), 1)
        with self.assertRaisesRegex(self.ev.EventError, "stream_unavailable"):
            em.event("started", "runtime_realization")
        self.assertEqual(len(attempts), 1)

    def test_different_attempt_preserves_logical_work_and_new_span(self):
        a = bridge.contexts("work-a", "one")
        b = bridge.contexts("work-a", "two")
        self.assertEqual(a[0]["operation_id"], b[0]["operation_id"])
        self.assertNotEqual(a[0]["trace_id"], b[0]["trace_id"])
        self.assertNotEqual(a[0]["attempt_id"], b[0]["attempt_id"])
        self.assertNotEqual(a[0]["span_id"], b[0]["span_id"])
        self.assertEqual(a[0]["source_sha"], bridge.R62_SOURCE_SHA)
        self.assertEqual(a[0]["target_sha256"],
                         hashlib.sha256(bridge.TARGET_VERSION.encode()).hexdigest())

    def test_no_raw_secret_payload_accepted_by_shared_emitter(self):
        em, raw, clock = self.producer()
        for method in (
            lambda: em.event("phase_enter", "secret://unknown"),
            lambda: em.event("started", "dispatch", code="some-private-password"),
            lambda: em.event("progress", "runtime_realization"),
        ):
            with self.assertRaises(self.ev.EventError):
                method()
        self.assertEqual(raw, [])

    def test_receiver_refuses_duplicate_json_and_malformed_event(self):
        for raw in (b'{"event":1,"event":2}', b'{"a":NaN}', b"not-json"):
            with self.subTest(raw=raw):
                with self.assertRaises(self.ev.EventError):
                    self.tr.decode(raw)

    def test_r64_adapter_does_not_create_new_admission_or_execute_native(self):
        self.assertEqual(bridge.FOUNDRY_COMMIT,
                         "e9bdcb8daa5317aa582361f07d15c219c0bb15b5")
        self.assertEqual(bridge.MANIFEST, "c" * 64)
        rows = bridge.contexts()
        self.assertEqual(rows[1]["component"], "executor")
        self.assertEqual(rows[2]["role"], "worker")
        self.assertEqual(len(bridge.PINS), 2)
        with self.assertRaisesRegex(bridge.BridgeRefusal, "GRAPH_IDENTITY_DRIFT"):
            foreign = copy.deepcopy(rows)
            foreign[2]["attempt_id"] = "f" * 32
            bridge.graph_checked(foreign, self.ev)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--foundry-root", type=Path, required=True)
    ROOT = parser.parse_args().foundry_root
    unittest.main(argv=[__file__], verbosity=2)
