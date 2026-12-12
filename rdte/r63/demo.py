#!/usr/bin/env python3
"""Safe CLI demonstration of configurable, independently verifiable LRO events."""
import argparse
import json
from pathlib import Path
import time
from .lifecycle import EventStream, Settings, validate_stream, EventRefusal


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, required=True, help='New absolute events.jsonl path')
    p.add_argument('--verbosity', choices=('trace', 'debug', 'info', 'warn', 'error'),
                   default='info')
    p.add_argument('--heartbeat-ms', type=int, default=200)
    p.add_argument('--log-every-n', type=int, default=1)
    p.add_argument('--progress-every-n', type=int, default=1)
    p.add_argument('--stall-after-ms', type=int, default=1000)
    p.add_argument('--fixture-delay-ms', type=int, default=500)
    a = p.parse_args(argv)
    config = Settings(verbosity=a.verbosity, heartbeat_ms=a.heartbeat_ms,
                      log_every_n=a.log_every_n, progress_every_n=a.progress_every_n,
                      stall_after_ms=a.stall_after_ms).checked()
    if not 0 <= a.fixture_delay_ms <= 2000:
        raise EventRefusal('DELAY_BOUND_REFUSED')
    identity = {'work_id': 'synthetic-btse', 'trace_id': 'r63-demo',
                'attempt_id': 'demo', 'producer_id': 'demo-runner',
                'manifest_sha256': 'c' * 64}
    with EventStream(a.out, identity, config) as w:
        w.transition('admission', 'screen', 'FIXTURE_ALLOWED')
        w.transition('dispatch', 'local', 'DISPATCHED')
        w.transition('execution', 'simulated-wait', 'RUNNING')
        w.start_heartbeats()
        w.log('debug', 'OPTIONAL_DEBUG_SIGNAL')
        w.progress(1, 2)
        time.sleep(a.fixture_delay_ms / 1000)
        w.progress(2, 2)
        w.transition('reconciliation', 'readback', 'VERIFIED')
        w.finish('SUCCEEDED')
    print(json.dumps(validate_stream(a.out), sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
