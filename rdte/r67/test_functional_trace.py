"""R67 canonical-source end-to-end Go R26 + libtorrent + Foundry trace.

Actual native libtorrent TCP is ONLY inside a disposable loopback network
namespace. Public synthetic source only. No HLIB, guest or provider claim.
"""
import json
import os
from pathlib import Path
import tempfile
import unittest

from rdte.r67.functional_trace import (
    FOUNDRY_REV, R66_DONOR, SCOPE, Refused, identities, functional, upstream
)

FOUNDRY = os.environ.get("BTSE_R67_FOUNDRY")
BINARY = os.environ.get("BTSE_R67_BINARY")


class FunctionalTraceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not FOUNDRY or not BINARY:
            raise RuntimeError("R67 exact upstream and Go fixture paths required")
        cls.foundry = Path(FOUNDRY)
        cls.binary = Path(BINARY)
        if os.environ.get("BTSE_R66_GENERATED_ONLY") != "1":
            raise RuntimeError("Synthetic gate required")
        cls.ev, cls.tr, cls.jo = upstream(cls.foundry)

    def test_real_task_via_shared_durable_foundry(self):
        with tempfile.TemporaryDirectory(prefix="btse-r67-owned-") as tmp:
            report = functional(Path(tmp), self.foundry, self.binary)
            self.assertEqual(report["classification"],
                             "HOSTED_R26_REAL_TRANSFER_AND_SHARED_FOUNDRY_CUSTODY_NOT_NATIVE")
            self.assertEqual(report["task_terminal"], "VERIFIED")
            self.assertEqual(report["source_foundry"], FOUNDRY_REV)
            self.assertEqual(report["source_r66"], R66_DONOR)
            self.assertEqual(report["verified_bytes"], 2_107_384)
            self.assertEqual(report["piece_count"], 129)
            self.assertGreater(report["native_progress_samples"], 0)
            self.assertEqual(report["staged_sha256"],
                             "96cbb5fd8b5f41ef241030923772c963b356c37e16cee41dc01f3de891d15caf")
            self.assertTrue(report["journal_cursor"]["records"] >= 14)
            self.assertEqual(report["event_count"], report["journal_cursor"]["records"])
            kinds = report["producer_kinds"]
            self.assertEqual(kinds, [["admission", "control"],
                                      ["executor", "observer"],
                                      ["runtime", "worker"],
                                      ["reconciler", "validator"]])
            self.assertEqual(len(report["foundry_live_projection"]["streams"]), 4)
            self.assertTrue(all(x["continuity"] == "CONTIGUOUS" for x in
                                report["foundry_live_projection"]["streams"]))
            self.assertFalse(report["origin_attested"])
            self.assertFalse(report["effects_verified_independently_on_native"])
            self.assertFalse(report["native_admission"])
            self.assertFalse(report["retry_authorized"])
            self.assertFalse(report["hlib_grant_proven"])
            self.assertFalse(report["gateway_egress_proven"])
            self.assertFalse(report["production_ready"])
            self.assertTrue((Path(tmp) / "foundry-events.jsonl").is_file())
            observed = report["foundry_replay_projection"]
            self.assertEqual([x["execution_outcome"] for x in observed["streams"]],
                             ["completed"] * 4)

    def test_work_kept_across_attempts_not_assignment_or_span(self):
        a = identities("same-work", "first", self.ev)
        b = identities("same-work", "second", self.ev)
        self.assertEqual(a[0]["operation_id"], b[0]["operation_id"])
        self.assertEqual(a[0]["trace_id"], b[0]["trace_id"])
        self.assertNotEqual(a[0]["attempt_id"], b[0]["attempt_id"])
        self.assertNotEqual(a[0]["assignment_id"], b[0]["assignment_id"])
        self.assertNotEqual(a[2]["span_id"], b[2]["span_id"])
        self.assertNotEqual(a[2]["incarnation_id"], b[2]["incarnation_id"])
        self.assertEqual(b[1]["parent_span_id"], b[0]["span_id"])
        self.assertEqual(b[2]["parent_span_id"], b[1]["span_id"])
        self.assertEqual(b[3]["parent_span_id"], b[2]["span_id"])

    def test_unsafe_work_identity_refused(self):
        for work in ("../escape", "camelCase", "https://x", "",
                     "a" * 65, "username:secret"):
            with self.subTest(work=work), self.assertRaisesRegex(
                    Refused, "HOSTED_WORK_ID_REFUSED"):
                identities(work, "first", self.ev)

    def test_source_pins_are_live_and_exact(self):
        for name, blob in self.jo.__dict__.items():
            if name == "SCHEMA":
                self.assertEqual(blob, "foundry-operation-journal/v1")
        self.assertEqual(self.ev.SCHEMA, "foundry-operation-event/v1")
        self.assertEqual(self.tr.MAX_BYTES, 16384)


if __name__ == "__main__":
    unittest.main(verbosity=2)
