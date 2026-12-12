"""Real hosted Go CLI + loopback RPC with cross-producer lifecycle traces."""
from __future__ import annotations

import copy
import hashlib
import json
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

from rdte.r62.test_provider_witness import Handler, CONTEXT, payloads
from .lifecycle import Settings, EventRefusal, parse, validate_stream
from .operate import run_ingress, run_provider, correlate


class OperationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[2]
        cls.build = tempfile.TemporaryDirectory()
        cls.bin = Path(cls.build.name) / 'btse-r62-ingress'
        cp = subprocess.run(['go', 'build', '-o', str(cls.bin), '.'],
                            cwd=root / 'rdte/r62/ingress', check=False,
                            capture_output=True, text=True, timeout=100,
                            env=dict(os.environ, GOTOOLCHAIN='local'))
        if cp.returncode:
            raise RuntimeError('Go fixture build failed: ' + cp.stderr[:3000])

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.workspace = self.root / 'owned'
        self.workspace.mkdir()
        self.output = self.root / 'evidence'
        self.output.mkdir()
        self.src = self.root / 'generated.tar'
        self.src.write_bytes(b'R63-only-generated-contents-' + bytes(range(256)) * 3)
        self.digest = hashlib.sha256(self.src.read_bytes()).hexdigest()
        self.identity = {
            'work_id': 'synthetic-btse', 'trace_id': 'trace-hosted-r63',
            'attempt_id': 'r63integration', 'producer_id': 'unused',
            'manifest_sha256': 'c' * 64,
        }
        self.context = copy.deepcopy(CONTEXT)
        self.context['attempt'] = self.identity['attempt_id']
        self.context['manifest_sha256'] = self.identity['manifest_sha256']
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.server.responses = payloads(self.context)
        self.server.calls = []
        self.server.mode = 'normal'
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.endpoint = 'http://127.0.0.1:%d/fixture-rpc' % self.server.server_port
        self.settings = Settings(verbosity='error', heartbeat_ms=50,
                                 stall_after_ms=160, log_every_n=3,
                                 progress_every_n=2)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.tmp.cleanup()

    def test_actual_ingress_and_real_loopback_provider_correlate(self):
        a = run_ingress(self.bin, self.src, self.workspace, self.output,
                        self.identity, self.digest, self.settings, fixture_latency_ms=180)
        b = run_provider(self.endpoint, self.context, self.output,
                         self.identity, self.settings, fixture_latency_ms=170,
                         caused_by_sha256=a['trace']['last_event_sha256'])
        combined = correlate(a, b)
        self.assertEqual(combined['classification'], 'HOSTED_TRACE_CORRELATED_NOT_NATIVE')
        self.assertFalse(combined['native_authorized'])
        self.assertEqual(self.server.calls,
                         ['system.version', 'app.query', 'filesystem.stat', 'core.get_jobs'])
        for stream in ('ingress-events.jsonl', 'provider-events.jsonl'):
            records = [parse(line) for line in (self.output/stream).read_text().splitlines()]
            self.assertGreaterEqual(sum(x['kind'] == 'heartbeat' for x in records), 2)
            self.assertEqual(validate_stream(self.output/stream)['stages_seen'],
                             ['admission', 'dispatch', 'execution', 'reconciliation'])
            self.assertEqual(records[-1]['state'], 'SUCCEEDED')
            self.assertTrue(all(x['native_authority'] == 'NOT_ADMITTED' for x in records))
        self.assertEqual(a['receipt']['bytes'], self.src.stat().st_size)
        self.assertTrue(a['readback']['idempotent'])
        self.assertEqual(b['receipt']['requested_methods'], self.server.calls)
        # GHA retains only synthetic, scoped cross-component source evidence.
        retained = os.environ.get('BTSE_R63_EVIDENCE_DIR')
        if retained:
            target = Path(retained)
            target.mkdir(parents=True, exist_ok=True)
            for name in ('ingress-events.jsonl', 'provider-events.jsonl'):
                (target / name).write_bytes((self.output / name).read_bytes())
            (target / 'reconciliation.json').write_text(
                json.dumps(combined, indent=2, sort_keys=True) + '\n', encoding='utf-8')

    def test_failed_real_ingress_retains_failure_terminal(self):
        with self.assertRaisesRegex(EventRefusal, 'OWNED_CHILD_FAILED'):
            run_ingress(self.bin, self.src, self.workspace, self.output,
                        self.identity, 'a' * 64, self.settings)
        report = validate_stream(self.output / 'ingress-events.jsonl')
        self.assertEqual(report['terminal'], 'FAILED')
        self.assertFalse(report['native_authorized'])

    def test_stale_job_observation_does_not_promote(self):
        self.server.responses['core.get_jobs']['attempt'] = 'stale'
        with self.assertRaisesRegex(Exception, 'JOB_ATTEMPT_NOT_BOUND'):
            run_provider(self.endpoint, self.context, self.output,
                         self.identity, self.settings)
        report = validate_stream(self.output / 'provider-events.jsonl')
        self.assertEqual(report['terminal'], 'FAILED')

    def test_cross_component_identity_mismatch_refused(self):
        a = {'trace': {'identity': dict(self.identity, producer_id='ingress-hosted'),
                       'terminal': 'SUCCEEDED', 'last_event_sha256': 'a' * 64}}
        b = {'trace': {'identity': dict(self.identity, producer_id='provider-hosted',
                                      manifest_sha256='d' * 64),
                       'terminal': 'SUCCEEDED', 'last_event_sha256': 'b' * 64}}
        with self.assertRaisesRegex(EventRefusal, 'CROSS_COMPONENT_IDENTITY_MISMATCH'):
            correlate(a, b)


if __name__ == '__main__':
    unittest.main()
