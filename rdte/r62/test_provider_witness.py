#!/usr/bin/env python3
"""Independent real loopback socket exercise for the read-only hosted provider."""
from __future__ import annotations

import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).parent))
import provider_witness as witness

CONTEXT = {
    "schema": witness.SCHEMA,
    "target": "TrueNAS-25.10.7",
    "phase": "RUNNING",
    "attempt": "r62fixture",
    "app_name": "rdte-btse-r62",
    "dataset": "rdtepool/btse-r62",
    "manifest_sha256": "a" * 64,
    "image_id": "sha256:" + "b" * 64,
}


def payloads(ctx=CONTEXT):
    return {
        "system.version": ctx["target"],
        "app.query": [{
            "name": ctx["app_name"], "state": "RUNNING", "image_id": ctx["image_id"],
            "attempt": ctx["attempt"], "active_workloads": {"containers": 1}}],
        "filesystem.stat": {"path": "/mnt/" + ctx["dataset"], "dataset": ctx["dataset"],
                            "exists": True, "type": "DIRECTORY", "attempt": ctx["attempt"]},
        "core.get_jobs": {"id": 1, "state": "SUCCESS", "method": "app.create",
                          "attempt": ctx["attempt"]},
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        return

    def do_POST(self):
        if self.path != "/fixture-rpc":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", 0))
        if length < 1 or length > 8192:
            self.send_error(413)
            return
        try:
            request = json.loads(self.rfile.read(length))
        except (ValueError, UnicodeError):
            self.send_error(400)
            return
        name = request.get("method")
        self.server.calls.append(name)
        if self.server.mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "https://example.invalid/")
            self.end_headers()
            return
        response = {"jsonrpc": "2.0", "id": request.get("id"),
                    "result": self.server.responses.get(name)}
        if self.server.mode == "wrong-id":
            response["id"] = 999
        if self.server.mode == "duplicate-json":
            raw = b'{"jsonrpc":"2.0","id":1,"result":null,"result":{}}'
        elif self.server.mode == "oversize":
            raw = b"x" * (witness.MAX_RESPONSE + 1)
        else:
            raw = json.dumps(response).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.ctx = copy.deepcopy(CONTEXT)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.responses = payloads()
        self.httpd.calls = []
        self.httpd.mode = "normal"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.endpoint = f"http://127.0.0.1:{self.httpd.server_port}/fixture-rpc"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)

    def evaluate(self):
        return witness.evaluate(self.ctx, witness.LoopbackObservation(self.endpoint))

    def test_running_true_socket_readonly_and_unknown_native(self):
        report = self.evaluate()
        self.assertEqual(report["classification"], "HOSTED_MODEL_ONLY_NOT_NATIVE")
        self.assertEqual(report["witness_gates"]["runtime"], "FIXTURE_MATCH")
        self.assertEqual(report["witness_gates"]["storage"], "FIXTURE_MATCH")
        self.assertEqual(report["witness_gates"]["platform_health"], "UNKNOWN")
        self.assertEqual(report["source_delivery_observer_freshness"], "UNKNOWN")
        self.assertFalse(report["native_executed"])
        self.assertFalse(report["provider_registered"])
        self.assertFalse(report["authority_satisfied"])
        self.assertEqual(self.httpd.calls, ["system.version", "app.query",
                                             "filesystem.stat", "core.get_jobs"])
        self.assertTrue(all(method in witness.METHODS for method in self.httpd.calls))

    def test_retired_no_app_dataset_and_successful_cleanup(self):
        self.ctx["phase"] = "RETIRED"
        self.httpd.responses["app.query"] = []
        self.httpd.responses["filesystem.stat"]["exists"] = False
        self.httpd.responses["core.get_jobs"]["method"] = "app.delete"
        result = self.evaluate()
        self.assertEqual(result["witness_gates"]["retirement"], "FIXTURE_MATCH")
        self.assertFalse(result["apply_authorized"])

    def test_retired_app_residue_refused(self):
        self.ctx["phase"] = "RETIRED"
        self.httpd.responses["filesystem.stat"]["exists"] = False
        self.httpd.responses["core.get_jobs"]["method"] = "app.delete"
        with self.assertRaisesRegex(witness.Refusal, "APP_RESIDUE"):
            self.evaluate()

    def test_retired_dataset_residue_refused(self):
        self.ctx["phase"] = "RETIRED"
        self.httpd.responses["app.query"] = []
        self.httpd.responses["core.get_jobs"]["method"] = "app.delete"
        with self.assertRaisesRegex(witness.Refusal, "STORAGE_RESIDUE"):
            self.evaluate()

    def test_foreign_app_image_refused(self):
        self.httpd.responses["app.query"][0]["image_id"] = "sha256:" + "f" * 64
        with self.assertRaisesRegex(witness.Refusal, "RUNTIME_IDENTITY_DRIFT"):
            self.evaluate()

    def test_nonrunning_app_refused(self):
        self.httpd.responses["app.query"][0]["active_workloads"]["containers"] = 0
        with self.assertRaisesRegex(witness.Refusal, "RUNTIME_NOT_HEALTHY"):
            self.evaluate()

    def test_dataset_owned_attempt_refused(self):
        self.httpd.responses["filesystem.stat"]["attempt"] = "other"
        with self.assertRaisesRegex(witness.Refusal, "STORAGE_IDENTITY_DRIFT"):
            self.evaluate()

    def test_stale_job_attempt_refused(self):
        self.httpd.responses["core.get_jobs"]["attempt"] = "stale"
        with self.assertRaisesRegex(witness.Refusal, "JOB_ATTEMPT_NOT_BOUND"):
            self.evaluate()

    def test_wrong_job_phase_refused(self):
        self.httpd.responses["core.get_jobs"]["method"] = "app.delete"
        with self.assertRaisesRegex(witness.Refusal, "JOB_PHASE_DRIFT"):
            self.evaluate()

    def test_wrong_system_version_refused(self):
        self.httpd.responses["system.version"] = "TrueNAS-25.10.8"
        with self.assertRaisesRegex(witness.Refusal, "PLATFORM_VERSION_MISMATCH"):
            self.evaluate()

    def test_duplicate_or_unknown_app_refused(self):
        self.httpd.responses["app.query"].append(copy.deepcopy(self.httpd.responses["app.query"][0]))
        with self.assertRaisesRegex(witness.Refusal, "APP_QUERY_AMBIGUOUS"):
            self.evaluate()

    def test_never_call_mutating_methods(self):
        reader = witness.LoopbackObservation(self.endpoint)
        with self.assertRaisesRegex(witness.Refusal, "METHOD_NOT_READ_ONLY"):
            reader.call("app.create", [])
        self.assertEqual(self.httpd.calls, [])

    def test_network_target_and_redirect_refused(self):
        for endpoint in ("http://localhost:5000/fixture-rpc",
                         "http://127.0.0.2:5000/fixture-rpc",
                         "https://127.0.0.1:5000/fixture-rpc",
                         "http://user:pass@127.0.0.1:5000/fixture-rpc",
                         self.endpoint.replace("fixture-rpc", "app/create")):
            with self.subTest(endpoint=endpoint):
                with self.assertRaisesRegex(witness.Refusal, "NON_LOOPBACK_ENDPOINT_REFUSED"):
                    witness.LoopbackObservation(endpoint)
        self.httpd.mode = "redirect"
        with self.assertRaisesRegex(witness.Refusal, "RPC_RESPONSE_REFUSED"):
            self.evaluate()

    def test_http_oversize_and_response_identity_refused(self):
        for mode, reason in (("oversize", "RPC_RESPONSE_REFUSED"),
                             ("wrong-id", "RPC_ENVELOPE_REFUSED"),
                             ("duplicate-json", "DUPLICATE_JSON_KEY")):
            with self.subTest(mode=mode):
                self.httpd.mode = mode
                with self.assertRaisesRegex(witness.Refusal, reason):
                    self.evaluate()

    def test_context_input_refusals(self):
        for change, reason in (
            ({"target": "TrueNAS-25.10.8"}, "TARGET_DRIFT"),
            ({"attempt": "../cross"}, "BAD_ATTEMPT"),
            ({"dataset": "otherpool/foo"}, "BAD_DATASET"),
            ({"image_id": "latest"}, "BAD_IMAGE_ID"),
            ({"manifest_sha256": "z" * 64}, "BAD_MANIFEST"),
            ({"phase": "APPLY"}, "INVALID_PHASE"),
            ({"app_name": "FOREIGN"}, "BAD_APP_NAME"),
        ):
            with self.subTest(change=change):
                with self.assertRaisesRegex(witness.Refusal, reason):
                    witness.context_checked(dict(self.ctx, **change))

    def test_cli_writes_exact_once_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            ctx = Path(td) / "context.json"
            out = Path(td) / "report.json"
            ctx.write_text(json.dumps(self.ctx), encoding="utf-8")
            args = ["--context", str(ctx), "--endpoint", self.endpoint, "--out", str(out)]
            self.assertEqual(witness.main(args), 0)
            report = witness.loads(out.read_bytes())
            self.assertEqual(report["classification"], "HOSTED_MODEL_ONLY_NOT_NATIVE")
            before = out.read_bytes()
            self.assertEqual(witness.main(args), 2)
            self.assertEqual(before, out.read_bytes())

    def test_deterministic_observations(self):
        first = self.evaluate()
        second = self.evaluate()
        self.assertEqual(first, second)
        self.assertEqual(len(first["requested_methods"]), 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
