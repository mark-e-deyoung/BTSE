"""Independent stdlib qualification for the R63 LRO event stream."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from .lifecycle import (EventStream, Settings, EventRefusal, parse, validate_stream,
                        diagnose_live, GENESIS)

IDENTITY = {'work_id': 'synthetic-btse', 'trace_id': 'trace-r63',
            'attempt_id': 'attempt-r63', 'producer_id': 'hosted-runner',
            'manifest_sha256': 'c' * 64}


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'events.jsonl'

    def tearDown(self):
        self.tmp.cleanup()

    def writer(self, config=Settings()):
        return EventStream(self.path, IDENTITY, config)

    def records(self):
        return [parse(line) for line in self.path.read_text().splitlines()]

    def start(self, writer):
        writer.transition('admission', 'screen', 'FIXTURE_ALLOWED')
        writer.transition('dispatch', 'bounded_claim', 'DISPATCHED')
        writer.transition('execution', 'run', 'RUNNING')

    def test_trace_order_and_chain_across_four_stages(self):
        with self.writer() as w:
            self.start(w)
            w.progress(1, 3)
            w.transition('execution', 'readback', 'RUNNING')
            w.progress(3, 3)
            w.transition('reconciliation', 'validate', 'VERIFIED')
            w.finish('SUCCEEDED')
        report = validate_stream(self.path)
        self.assertEqual(report['stages_seen'],
                         ['admission', 'dispatch', 'execution', 'reconciliation'])
        self.assertEqual(report['terminal'], 'SUCCEEDED')
        self.assertEqual(report['events'], 8)
        self.assertFalse(report['native_authorized'])
        self.assertEqual(self.records()[0]['previous_sha256'], GENESIS)

    def test_heartbeat_while_work_blocks_no_progress_fraud(self):
        cfg = Settings(verbosity='error', heartbeat_ms=50, stall_after_ms=150)
        with self.writer(cfg) as w:
            self.start(w)
            w.progress(1, 4)
            w.start_heartbeats()
            time.sleep(.31)
            w.transition('reconciliation', 'verify', 'VERIFIED')
            w.finish('SUCCEEDED')
        beats = [r for r in self.records() if r['kind'] == 'heartbeat']
        self.assertGreaterEqual(len(beats), 3)
        self.assertTrue(all(b['detail']['age_since_progress_ms'] >= 0 for b in beats))
        self.assertGreater(beats[-1]['detail']['age_since_progress_ms'], 150)
        self.assertEqual(validate_stream(self.path)['terminal'], 'SUCCEEDED')

    def test_adjustable_verbosity_and_sampling_never_drop_critical(self):
        cfg = Settings(verbosity='error', log_every_n=3, progress_every_n=4)
        with self.writer(cfg) as w:
            self.start(w)
            for i in range(1, 9):
                w.log('debug', 'DEBUG_DETAIL')
                w.progress(i, 8)
            w.log('error', 'CRITICAL_OBSERVATION')
            w.transition('reconciliation', 'verify', 'VERIFIED')
            w.finish('SUCCEEDED')
        rows = self.records()
        self.assertEqual(sum(r['kind'] == 'progress' for r in rows), 2)
        self.assertEqual(sum(r['code'] == 'DEBUG_DETAIL' for r in rows), 0)
        self.assertEqual(sum(r['code'] == 'CRITICAL_OBSERVATION' for r in rows), 1)
        self.assertEqual(rows[-1]['detail']['dropped_logs'], 8)
        self.assertEqual(rows[-1]['detail']['dropped_progress'], 6)
        self.assertEqual(sum(r['kind'] == 'transition' for r in rows), 4)
        self.assertEqual(validate_stream(self.path)['terminal'], 'SUCCEEDED')

    def test_dynamic_reconfigure_frequency_audited(self):
        with self.writer(Settings(verbosity='error', heartbeat_ms=200,
                                  stall_after_ms=500)) as w:
            self.start(w)
            w.start_heartbeats()
            w.reconfigure(Settings(verbosity='debug', heartbeat_ms=50,
                                   log_every_n=2, progress_every_n=2,
                                   stall_after_ms=200))
            time.sleep(.17)
            w.log('debug', 'TRACE_STATE')
            w.log('debug', 'TRACE_STATE')
            w.transition('reconciliation', 'verify', 'VERIFIED')
            w.finish('SUCCEEDED')
        rows = self.records()
        self.assertTrue(any(x['kind'] == 'configuration'
                            and x['config_revision'] == 2 for x in rows))
        self.assertGreaterEqual(sum(x['kind'] == 'heartbeat' for x in rows), 2)
        self.assertEqual(sum(x['code'] == 'TRACE_STATE' for x in rows), 1)
        self.assertEqual(validate_stream(self.path)['terminal'], 'SUCCEEDED')

    def test_invalid_frequencies_and_codes_refused(self):
        for cfg in [Settings(heartbeat_ms=0), Settings(heartbeat_ms=49),
                    Settings(heartbeat_ms=300001), Settings(log_every_n=0),
                    Settings(progress_every_n=0), Settings(verbosity='noisy'),
                    Settings(heartbeat_ms=100, stall_after_ms=150)]:
            with self.subTest(cfg=cfg), self.assertRaises(EventRefusal):
                cfg.checked()
        with self.writer() as w:
            self.start(w)
            with self.assertRaisesRegex(EventRefusal, 'DETAIL_FIELDS_REFUSED'):
                w._emit('log', 'info', 'ANYTHING',
                        detail={'secret': 'forbidden'})
            with self.assertRaisesRegex(EventRefusal, 'STAGE_ORDER_REFUSED'):
                w.transition('admission', 'retry', 'HELD')
            with self.assertRaisesRegex(EventRefusal, 'PROGRESS_RANGE_REFUSED'):
                w.progress(99, 1)
            w.finish('FAILED')

    def test_reject_overwrite_and_multiwriter_collision(self):
        with self.writer() as w:
            w.transition('admission', 'screen', 'HELD')
            w.finish('HELD')
        with self.assertRaises(FileExistsError):
            self.writer()

    def test_abandoned_operation_is_not_success(self):
        with self.writer() as w:
            self.start(w)
        self.assertEqual(validate_stream(self.path)['terminal'], 'INCOMPLETE')

    def test_tamper_and_gap_fail_independent_validation(self):
        with self.writer() as w:
            self.start(w)
            w.transition('reconciliation', 'verify', 'VERIFIED')
            w.finish('SUCCEEDED')
        valid = self.path.read_text()
        rows = self.records()
        rows[1]['state'] = 'SPOOFED'
        self.path.write_text('\n'.join(json.dumps(x) for x in rows) + '\n')
        with self.assertRaisesRegex(EventRefusal, 'EVENT_DIGEST_REFUSED'):
            validate_stream(self.path)
        self.path.write_text(valid)
        rows = self.records()
        rows.pop(1)
        self.path.write_text('\n'.join(json.dumps(x) for x in rows) + '\n')
        with self.assertRaisesRegex(EventRefusal, 'EVENT_SEQUENCE_REFUSED'):
            validate_stream(self.path)

    def test_live_diagnosis_stall_vs_heartbeat_loss(self):
        pulses = [{'kind': 'progress', 'elapsed_ms': 100},
                  {'kind': 'heartbeat', 'elapsed_ms': 200},
                  {'kind': 'heartbeat', 'elapsed_ms': 450}]
        self.assertEqual(diagnose_live(pulses, 500, heartbeat_deadline_ms=150,
                                       stall_after_ms=250), 'LIVE_BUT_STALLED')
        self.assertEqual(diagnose_live(pulses, 900, heartbeat_deadline_ms=150,
                                       stall_after_ms=250), 'HEARTBEAT_LOST')
        pulses.append({'kind': 'progress', 'elapsed_ms': 480})
        self.assertEqual(diagnose_live(pulses, 500, heartbeat_deadline_ms=150,
                                       stall_after_ms=250), 'LIVE_AND_PROGRESSING')
        pulses.append({'kind': 'terminal', 'state': 'FAILED', 'elapsed_ms': 500})
        self.assertEqual(diagnose_live(pulses, 550, heartbeat_deadline_ms=150,
                                       stall_after_ms=250), 'TERMINAL_FAILED')

    def test_multiple_independent_producers_share_one_causal_identity(self):
        a = self.writer()
        other = Path(self.tmp.name) / 'provider.jsonl'
        b = EventStream(other, dict(IDENTITY, producer_id='provider-witness'))
        try:
            self.start(a)
            b.transition('admission', 'screen', 'FIXTURE_ALLOWED')
            b.transition('dispatch', 'call', 'DISPATCHED')
            b.transition('execution', 'probe', 'RUNNING')
            b.progress(1, 1)
            a.transition('reconciliation', 'verify', 'VERIFIED')
            b.transition('reconciliation', 'verify', 'VERIFIED')
            a.finish('SUCCEEDED')
            b.finish('SUCCEEDED')
        finally:
            a.close()
            b.close()
        ar, br = validate_stream(self.path), validate_stream(other)
        self.assertEqual(ar['identity']['trace_id'], br['identity']['trace_id'])
        self.assertNotEqual(ar['identity']['producer_id'], br['identity']['producer_id'])
        self.assertNotEqual(ar['last_event_sha256'], br['last_event_sha256'])

    def test_long_held_admission_dispatch_and_reconciliation_still_heartbeat(self):
        with self.writer(Settings(verbosity='error', heartbeat_ms=50, stall_after_ms=200)) as w:
            w.transition('admission', 'queue-wait', 'HELD')
            w.start_heartbeats()
            time.sleep(.23)
            w.transition('dispatch', 'bounded-wait', 'QUEUED')
            time.sleep(.23)
            w.transition('execution', 'run', 'RUNNING')
            w.progress(1, 1)
            w.transition('reconciliation', 'retention', 'RUNNING')
            time.sleep(.23)
            w.finish('HELD')
        rows = self.records()
        stages = {e['stage'] for e in rows if e['kind'] == 'heartbeat'}
        self.assertTrue({'admission', 'dispatch', 'reconciliation'} <= stages)
        self.assertTrue(all(e['state'] == 'ALIVE' for e in rows if e['kind'] == 'heartbeat'))
        self.assertEqual(validate_stream(self.path)['terminal'], 'HELD')

    def test_post_terminal_events_refused_before_mutation(self):
        with self.writer() as w:
            w.transition('admission', 'review', 'HELD')
            w.finish('HELD')
            before = self.path.read_bytes()
            with self.assertRaisesRegex(EventRefusal, 'EVENT_AFTER_TERMINAL'):
                w.heartbeat()
            self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(validate_stream(self.path)['terminal'], 'HELD')

    def test_sampled_progress_does_not_create_spurious_stall(self):
        pulses = [{'kind': 'heartbeat', 'elapsed_ms': 450,
                   'detail': {'age_since_progress_ms': 40}}]
        self.assertEqual(diagnose_live(pulses, 500, heartbeat_deadline_ms=150,
                                       stall_after_ms=250), 'LIVE_AND_PROGRESSING')
        pulses[0]['detail']['age_since_progress_ms'] = 320
        self.assertEqual(diagnose_live(pulses, 500, heartbeat_deadline_ms=150,
                                       stall_after_ms=250), 'LIVE_BUT_STALLED')


if __name__ == '__main__':
    unittest.main()
