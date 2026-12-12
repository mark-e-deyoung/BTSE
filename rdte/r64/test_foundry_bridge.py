"""R64: actual Go ingester + R62 loopback RPC under exact shared Foundry semantics."""
from __future__ import annotations

import copy
import hashlib
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

from rdte.r62.test_provider_witness import Handler, CONTEXT, payloads
from rdte.r64 import foundry_bridge as bridge

ROOT = None


class BridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if ROOT is None:
            raise RuntimeError("Pass exact Foundry checkout via --foundry-root")
        cls.upstream = Path(ROOT)
        cls.ev, cls.tr = bridge.source(cls.upstream)
        cls.build = tempfile.TemporaryDirectory()
        cls.bin = Path(cls.build.name) / "btse-r62-ingress"
        source_root = Path(__file__).resolve().parents[2] / "rdte/r62/ingress"
        cp = subprocess.run(["go", "build", "-o", str(cls.bin), "."],
                            cwd=source_root, env=dict(os.environ, GOTOOLCHAIN="local"),
                            timeout=100, check=False, capture_output=True, text=True)
        if cp.returncode:
            raise RuntimeError("R62 Go ingester build failed: " + cp.stderr[:2500])

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.workspace = self.root / "owned"
        self.workspace.mkdir()
        self.src = self.root / "source.tar"
        self.src.write_bytes(b"synthetic-r64-pinned-contents:" + bytes(range(256)) * 3)
        self.digest = hashlib.sha256(self.src.read_bytes()).hexdigest()
        self.context = copy.deepcopy(CONTEXT)
        self.context["attempt"] = "first"
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.responses = payloads(self.context)
        self.server.calls = []
        self.server.mode = "normal"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.endpoint = f"http://127.0.0.1:{self.server.server_port}/fixture-rpc"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.temp.cleanup()

    def run_positive(self):
        return bridge.run_hosted(self.upstream, self.bin, self.src, self.workspace,
                                 self.digest, self.endpoint, self.context)

    def test_exact_pins_and_w3c_ancestry(self):
        ev, tr = bridge.source(self.upstream)
        self.assertEqual(ev.SCHEMA, "foundry-operation-event/v1")
        self.assertTrue(hasattr(tr, "Trace"))
        rows = bridge.graph_checked(bridge.contexts("testwork", "testattempt"), ev)
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(len(r["trace_id"]) == 32 and
                            len(r["span_id"]) == 16 for r in rows))
        self.assertEqual([r["parent_span_id"] for r in rows],
                         [None, rows[0]["span_id"], rows[1]["span_id"],
                          rows[2]["span_id"]])
        self.assertEqual(len({r["incarnation_id"] for r in rows}), 4)
        self.assertEqual(len({r["clock_domain_id"] for r in rows}), 4)
        self.assertEqual(rows[0]["attempt_id"],
                         bridge.contexts("testwork", "testattempt")[0]["attempt_id"])
        self.assertNotEqual(rows[0]["attempt_id"],
                            bridge.contexts("testwork", "different")[0]["attempt_id"])
        self.assertEqual(rows[0]["operation_id"],
                         bridge.contexts("testwork", "different")[0]["operation_id"])

    def test_actual_go_and_real_loopback_witness_through_foundry_trace(self):
        doc = self.run_positive()
        self.assertEqual(doc["classification"], "HOSTED_SHARED_FOUNDRY_TRACE_NOT_NATIVE")
        self.assertFalse(doc["native_admission"])
        self.assertFalse(doc["native_verified"])
        self.assertFalse(doc["operator_effect_authorized"])
        self.assertEqual(doc["provider_readonly_methods"],
                         ["system.version", "app.query", "filesystem.stat", "core.get_jobs"])
        self.assertEqual(self.server.calls, doc["provider_readonly_methods"])
        trace = doc["foundry_projection"]
        self.assertEqual(trace["schema"], "foundry-operation-trace-projection/v1")
        self.assertFalse(trace["origin_attested"])
        self.assertFalse(trace["effects_verified"])
        self.assertFalse(trace["admission_inferred"])
        self.assertFalse(trace["retry_authorized"])
        streams = trace["streams"]
        self.assertEqual(len(streams), 4)
        self.assertEqual([s["component"] for s in streams],
                         ["admission", "executor", "runtime", "reconciler"])
        self.assertTrue(all(s["continuity"] == "CONTIGUOUS" and
                            s["execution_outcome"] == "completed" for s in streams))
        self.assertIsNone(streams[0]["heartbeat_age_ns"])
        self.assertIsNotNone(streams[1]["heartbeat_age_ns"])
        self.assertIsNotNone(streams[2]["heartbeat_age_ns"])
        self.assertIsNotNone(streams[2]["progress_digest"])
        self.assertEqual(len(doc["receipt_hashes"]), 3)
        events = doc["raw_events"]
        for component, kind in (("executor", "observer_heartbeat"),
                                ("runtime", "worker_heartbeat")):
            self.assertTrue(any(f'"event":"{kind}"' in raw for raw in events[component]))
        self.assertTrue(all('"traceparent":"00-' in r
                            for component in events for r in events[component]))
        # Retain exact public-safe receipts under the CI evidence root.
        evidence_root = os.environ.get("BTSE_R64_EVIDENCE_DIR")
        if evidence_root:
            root = Path(evidence_root)
            root.mkdir(parents=True, exist_ok=True)
            out = {k: v for k, v in doc.items() if k != "raw_events"}
            (root / "trace.json").write_text(
                __import__("json").dumps(out, indent=2, sort_keys=True) + "\n")
            for component, lines in events.items():
                (root / (component + ".jsonl")).write_text("".join(lines))
                saved = (root / (component + ".jsonl")).read_text().splitlines()
                self.assertEqual(len(saved), len(lines))
                self.assertTrue(all(line.strip() for line in saved))
                self.assertEqual([__import__("json").loads(line)["sequence"]
                                  for line in saved], list(range(1, len(lines) + 1)))

    def test_native_authority_and_context_refusal(self):
        bad = copy.deepcopy(self.context)
        bad["attempt"] = "native-candidate"
        with self.assertRaisesRegex(bridge.BridgeRefusal, "PRODUCT_CONTEXT_DRIFT"):
            bridge.run_hosted(self.upstream, self.bin, self.src, self.workspace,
                              self.digest, self.endpoint, bad)
        # Exact source+attempt mismatch never converts synthetic admission to native.
        with self.assertRaisesRegex(bridge.BridgeRefusal, "BAD_CONTENT_HASH"):
            bridge.run_hosted(self.upstream, self.bin, self.src, self.workspace,
                              "Z" * 64, self.endpoint, self.context)

    def test_invalid_source_digest_triggers_refusal_not_retry(self):
        with self.assertRaisesRegex(bridge.BridgeRefusal, "HOSTED_INGRESS_FAILED"):
            bridge.run_hosted(self.upstream, self.bin, self.src, self.workspace,
                              "f" * 64, self.endpoint, self.context)
        self.assertEqual(self.server.calls, [])

    def test_untrusted_foreign_runtime_probe_is_refused(self):
        self.server.responses["app.query"][0]["image_id"] = "sha256:" + "d" * 64
        with self.assertRaisesRegex(Exception, "RUNTIME_IDENTITY_DRIFT"):
            self.run_positive()

    def test_false_foundry_context_parent_refused(self):
        rows = bridge.contexts()
        rows[2]["parent_span_id"] = rows[0]["span_id"]
        with self.assertRaisesRegex(bridge.BridgeRefusal, "GRAPH_PARENT_REFUSED"):
            bridge.graph_checked(rows, self.ev)

    def test_foundry_import_refuses_source_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "tools").mkdir()
            for rel in bridge.PINS:
                dest = root / rel
                dest.write_bytes((self.upstream / rel).read_bytes())
            with self.assertRaisesRegex(bridge.BridgeRefusal, "FOUNDRY_SOURCE_PIN_MISMATCH"):
                (root / "tools/foundry_operation_events.py").write_bytes(b"print('spoof')\n")
                bridge.source(root)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--foundry-root", type=Path, required=True)
    ROOT = parser.parse_args().foundry_root
    unittest.main(argv=[__file__], verbosity=2)
