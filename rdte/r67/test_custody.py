"""Independent R67 audit of Foundry's *original* source-pinned durable receiver.

These are isolated generated event fixtures, separate from actual native
libtorrent/Go R26 task execution. A coherent event journal is not an
authenticated origin nor a verified native guest effect.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest

from rdte.r67.functional_trace import FOUNDRY_BLOBS, Refused, identities, upstream

FOUNDRY = os.environ.get("BTSE_R67_FOUNDRY")


class CustodyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not FOUNDRY:
            raise RuntimeError("BTSE_R67_FOUNDRY required")
        cls.ev, cls.tr, cls.jo = upstream(Path(FOUNDRY))
        cls.contexts = identities("custody-fixture", "first", cls.ev)

    def test_worker_alive_in_original_clock_not_after_replay(self):
        with tempfile.TemporaryDirectory(prefix="btse-r67-owned-") as directory:
            path = Path(directory) / "journal.jsonl"
            lines = []
            with self.jo.Journal.create(path, self.contexts, max_events=64,
                                         max_records=128) as journal:
                def sink(row):
                    raw = row.encode()
                    status = journal.ingest(raw, time.monotonic_ns(), delivery="live")
                    self.assertEqual(status["disposition"], "ACCEPTED")
                    lines.append(raw)
                emitter = self.ev.Emitter(self.contexts[2],
                                          {"heartbeat_detail": "detailed"}, sink)
                emitter.event("started", "runtime_realization")
                emitter.heartbeat("runtime_realization")
                emitter.event("progress", "runtime_realization",
                              evidence_sha256="b" * 64)
                cursor = journal.cursor()
                live = journal.project(time.monotonic_ns())["streams"][2]
                self.assertEqual(live["heartbeat_freshness"], "RECENT")
                self.assertIsNotNone(live["progress_age_ns"])
            with self.jo.Journal.resume(path, self.contexts, cursor) as historical:
                stream = historical.project(time.monotonic_ns())["streams"][2]
                self.assertEqual(stream["heartbeat_freshness"], "UNKNOWN")
                self.assertIsNone(stream["progress_age_ns"])
                self.assertEqual(stream["continuity"], "CONTIGUOUS")
                self.assertIsNone(stream["execution_outcome"])
                self.assertFalse(historical.project(time.monotonic_ns())["origin_attested"])
                self.assertFalse(historical.project(time.monotonic_ns())["retry_authorized"])
                self.assertEqual(historical.cursor(), cursor)
                self.assertEqual(len(historical.timeline(limit=32)["records"]), len(lines))

    def test_exact_anchor_rejects_modified_file_and_stale_tail(self):
        with tempfile.TemporaryDirectory(prefix="btse-r67-owned-") as directory:
            path = Path(directory) / "journal.jsonl"
            with self.jo.Journal.create(path, self.contexts) as journal:
                actor = self.ev.Emitter(self.contexts[1], {},
                    lambda line: journal.ingest(line.encode(), time.monotonic_ns(), delivery="live"))
                actor.event("started", "dispatch")
                prior = journal.cursor()
                actor.heartbeat("dispatch")
                final = journal.cursor()
            # A stale prefix must not be interpreted as the complete history.
            with self.assertRaises(self.ev.EventError):
                self.jo.Journal.resume(path, self.contexts, prior)
            # A caller with exact independently retained tail can reopen only
            # the unmodified archive.
            with self.jo.Journal.resume(path, self.contexts, final) as replay:
                self.assertEqual(replay.cursor(), final)
            raw = bytearray(path.read_bytes())
            idx = len(raw) // 2
            raw[idx] = raw[idx] ^ 1
            path.write_bytes(raw)
            with self.assertRaises(self.ev.EventError):
                self.jo.Journal.resume(path, self.contexts, final)

    def test_immutable_timeline_prefix_and_invalid_cursor(self):
        with tempfile.TemporaryDirectory(prefix="btse-r67-owned-") as directory:
            path = Path(directory) / "journal.jsonl"
            with self.jo.Journal.create(path, self.contexts) as journal:
                emitter = self.ev.Emitter(self.contexts[2], {}, lambda row:
                    journal.ingest(row.encode(), time.monotonic_ns(), delivery="live"))
                emitter.event("started", "runtime_realization")
                emitter.heartbeat("runtime_realization")
                emitter.event("progress", "runtime_realization", evidence_sha256="e"*64)
                snapshot = journal.cursor()
                first = journal.timeline(through=snapshot, limit=2)
                self.assertEqual(len(first["records"]), 2)
                self.assertTrue(first["has_more"])
                emitter.event("verification", "qualification", outcome="verified")
                emitter.event("terminal", "qualification", outcome="completed")
                second = journal.timeline(after=first["next_cursor"],
                                          through=snapshot, limit=2)
                self.assertEqual(len(second["records"]), 1)
                self.assertEqual(second["records"][0]["event"]["event"], "progress")
                self.assertEqual(second["snapshot_cursor"], snapshot)
                self.assertEqual(first["records"][0]["ordinal"], 1)
                self.assertEqual(second["records"][0]["ordinal"], 3)
                corrupt = dict(snapshot, tail_sha256="f"*64)
                with self.assertRaises(self.ev.EventError):
                    journal.timeline(through=corrupt)
                self.assertEqual(journal.cursor()["records"], 5)

    def test_foreign_producer_is_not_an_authority_or_allowed_write(self):
        with tempfile.TemporaryDirectory(prefix="btse-r67-owned-") as directory:
            path = Path(directory) / "journal.jsonl"
            foreign = identities("another-work", "first", self.ev)[2]
            with self.jo.Journal.create(path, self.contexts) as journal:
                actor = self.ev.Emitter(foreign, {}, lambda raw:
                    journal.ingest(raw.encode(), time.monotonic_ns(), delivery="live"))
                with self.assertRaises(self.ev.EventError):
                    actor.event("started", "runtime_realization")
                self.assertEqual(journal.cursor()["records"], 0)

    def test_live_config_change_must_have_external_authorizer(self):
        with tempfile.TemporaryDirectory(prefix="btse-r67-owned-") as directory:
            path = Path(directory) / "journal.jsonl"
            with self.jo.Journal.create(path, self.contexts) as journal:
                emitter = self.ev.Emitter(self.contexts[2], {}, lambda raw:
                    journal.ingest(raw.encode(), time.monotonic_ns(), delivery="live"))
                emitter.event("started", "runtime_realization")
                new = self.ev.validate_policy({"heartbeat_interval_s": 1,
                                               "stale_after_s": 3})
                # A fixture cannot claim authorized runtime policy mutation.
                with self.assertRaises(self.ev.EventError):
                    emitter.update_policy("runtime_realization", new,
                                          expected_revision=0, grant_sha256="c"*64)
                self.assertFalse(journal.project(time.monotonic_ns())["admission_inferred"])

    def test_upstream_pin_drift_refused_without_loading_new_module(self):
        with tempfile.TemporaryDirectory(prefix="btse-r67-upstream-") as directory:
            root = Path(directory)
            tools = root / "tools"
            tools.mkdir()
            for name in FOUNDRY_BLOBS:
                (tools / name).write_bytes((Path(FOUNDRY)/"tools"/name).read_bytes())
            (tools / "foundry_operation_trace.py").write_text("print('spoof')\n")
            with self.assertRaisesRegex(Refused, "FOUNDRY_BLOB_DRIFT"):
                upstream(root)


if __name__ == "__main__":
    unittest.main(verbosity=2)
