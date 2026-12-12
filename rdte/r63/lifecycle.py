#!/usr/bin/env python3
"""Bounded append-only LRO lifecycle events for public/synthetic RDT&E.

This component records *claims* and trace correlation, not authority grants.
Each producer owns exactly one immutable JSONL stream; separate producers must
reconcile their receipts rather than share a file or a sequence counter.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any

SCHEMA = 'btse-lro-event/v1'
STAGES = ('admission', 'dispatch', 'execution', 'reconciliation')
LEVELS = {'trace': 10, 'debug': 20, 'info': 30, 'warn': 40, 'error': 50}
ID = re.compile(r'^[a-z0-9][a-z0-9_.-]{0,63}$')
CODE = re.compile(r'^[A-Z][A-Z0-9_]{0,63}$')
SHA = re.compile(r'^[0-9a-f]{64}$')
GENESIS = '0' * 64


class EventRefusal(ValueError):
    pass


def need(ok: bool, code: str) -> None:
    if not ok:
        raise EventRefusal(code)


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'DUPLICATE_EVENT_JSON_KEY')
        result[key] = value
    return result


def parse(raw: str) -> dict:
    def reject_constant(_):
        raise EventRefusal('NONFINITE_EVENT_JSON')
    try:
        doc = json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)
    except (ValueError, UnicodeError, RecursionError) as error:
        if isinstance(error, EventRefusal):
            raise
        raise EventRefusal('MALFORMED_EVENT_JSON') from error
    need(type(doc) is dict, 'EVENT_NOT_OBJECT')
    return doc


@dataclass(frozen=True)
class Settings:
    verbosity: str = 'info'
    heartbeat_ms: int = 1000
    log_every_n: int = 1
    progress_every_n: int = 1
    stall_after_ms: int = 6000
    max_records: int = 10000

    def checked(self) -> 'Settings':
        need(self.verbosity in LEVELS, 'VERBOSITY_REFUSED')
        for field in ('heartbeat_ms', 'log_every_n', 'progress_every_n', 'stall_after_ms', 'max_records'):
            value = getattr(self, field)
            need(type(value) is int, 'INVALID_' + field.upper())
        need(50 <= self.heartbeat_ms <= 300000, 'HEARTBEAT_INTERVAL_REFUSED')
        need(1 <= self.log_every_n <= 10000, 'LOG_FREQUENCY_REFUSED')
        need(1 <= self.progress_every_n <= 10000, 'PROGRESS_FREQUENCY_REFUSED')
        need(self.stall_after_ms >= self.heartbeat_ms * 2 and self.stall_after_ms <= 86400000,
             'STALL_THRESHOLD_REFUSED')
        need(64 <= self.max_records <= 100000, 'RECORD_BUDGET_REFUSED')
        return self


def checked_identity(identity: dict) -> dict:
    need(type(identity) is dict and set(identity) == {
         'work_id', 'trace_id', 'attempt_id', 'producer_id', 'manifest_sha256'}, 'IDENTITY_SHAPE_REFUSED')
    for key in ('work_id', 'trace_id', 'attempt_id', 'producer_id'):
        need(type(identity[key]) is str and ID.fullmatch(identity[key]) is not None,
             'IDENTITY_' + key.upper() + '_REFUSED')
    need(type(identity['manifest_sha256']) is str and SHA.fullmatch(identity['manifest_sha256']) is not None,
         'IDENTITY_MANIFEST_REFUSED')
    return dict(identity)


class EventStream:
    """One writer for one producer and attempt; no global in-process registry."""

    def __init__(self, path: Path, identity: dict, config: Settings = Settings(),
                 parent_event_sha256: str = GENESIS):
        self.identity = checked_identity(identity)
        need(type(parent_event_sha256) is str and SHA.fullmatch(parent_event_sha256) is not None,
             'PARENT_EVENT_REFUSED')
        self.parent_event_sha256 = parent_event_sha256
        self.config = config.checked()
        path = Path(path)
        need(path.is_absolute() and not path.is_symlink(), 'EVENT_PATH_REFUSED')
        need(path.parent.is_dir() and not path.parent.is_symlink(), 'EVENT_PARENT_REFUSED')
        self.path = path
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None
        self._sequence = 0
        self._prior = GENESIS
        self._stage_index = -1
        self._stage = 'admission'
        self._phase = 'initial'
        self._last_progress_ns = time.monotonic_ns()
        self._start_ns = self._last_progress_ns
        self._total_logs = 0
        self._total_progress = 0
        self._dropped_logs = 0
        self._dropped_progress = 0
        self._closed = False
        self._terminal = False
        self._revisions = 1
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, 'O_NOFOLLOW'):
            flags |= os.O_NOFOLLOW
        self._file = os.fdopen(os.open(path, flags, 0o600), 'w', encoding='utf-8')

    def _emit(self, kind: str, severity: str, code: str, *, state: str = 'UNKNOWN',
              detail: dict | None = None):
        need(severity in LEVELS and CODE.fullmatch(code) is not None and
             CODE.fullmatch(state) is not None, 'EVENT_CODE_REFUSED')
        # Unbounded arbitrary messages/attributes are forbidden: diagnostics
        # should retain code and bounded, explicit progress values, no secrets.
        need(detail is None or (type(detail) is dict and set(detail) <= {
             'current', 'total', 'unit', 'age_since_progress_ms',
             'heartbeat_ms', 'log_every_n', 'progress_every_n', 'verbosity',
             'stall_after_ms', 'dropped_logs', 'dropped_progress'}), 'DETAIL_FIELDS_REFUSED')
        if detail:
            need(len(canonical(detail)) <= 512, 'DETAIL_SIZE_REFUSED')
        with self._lock:
            need(not self._closed, 'EVENT_STREAM_CLOSED')
            need(not self._terminal or kind == 'terminal', 'EVENT_AFTER_TERMINAL')
            need(self._sequence < self.config.max_records, 'EVENT_RECORD_BUDGET_EXHAUSTED')
            now_ns = time.monotonic_ns()
            event = {
                'schema': SCHEMA, **self.identity,
                'event_id': self.identity['producer_id'] + ':' + str(self._sequence + 1),
                'sequence': self._sequence + 1,
                'stage': self._stage, 'phase': self._phase,
                'kind': kind, 'severity': severity, 'code': code, 'state': state,
                'time_utc': datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
                'elapsed_ms': max(0, (now_ns - self._start_ns) // 1_000_000),
                'scope': 'HOSTED_FIXTURE_ONLY', 'native_authority': 'NOT_ADMITTED',
                'origin_role': 'observer',
                'config_revision': self._revisions,
                'heartbeat_interval_ms': self.config.heartbeat_ms,
                'previous_sha256': self._prior,
                'parent_event_sha256': self.parent_event_sha256,
                'detail': detail or {},
            }
            event['event_sha256'] = hashlib.sha256(self._prior.encode('ascii') + canonical(event)).hexdigest()
            self._file.write(canonical(event).decode('utf-8') + '\n')
            self._file.flush()
            os.fsync(self._file.fileno())
            self._prior = event['event_sha256']
            self._sequence += 1
            return event

    def transition(self, stage: str, phase: str, state: str, *, code: str = 'PHASE_TRANSITION'):
        need(stage in STAGES, 'STAGE_REFUSED')
        need(type(phase) is str and ID.fullmatch(phase) is not None, 'PHASE_REFUSED')
        idx = STAGES.index(stage)
        with self._lock:
            need(idx >= self._stage_index and idx - self._stage_index <= 1, 'STAGE_ORDER_REFUSED')
            self._stage_index = idx
            self._stage = stage
            self._phase = phase
            return self._emit('transition', 'info', code, state=state)

    def heartbeat(self):
        with self._lock:
            return self._emit('heartbeat', 'info', 'OBSERVER_ALIVE', state='ALIVE', detail={
                'age_since_progress_ms': max(0, (time.monotonic_ns() - self._last_progress_ns) // 1_000_000),
                'heartbeat_ms': self.config.heartbeat_ms,
            })

    def progress(self, current: int, total: int, unit: str = 'steps'):
        need(type(current) is int and type(total) is int and 0 <= current <= total <= 10**12,
             'PROGRESS_RANGE_REFUSED')
        need(unit in {'steps', 'bytes', 'items'}, 'PROGRESS_UNIT_REFUSED')
        with self._lock:
            self._last_progress_ns = time.monotonic_ns()
            self._total_progress += 1
            if self._total_progress % self.config.progress_every_n:
                self._dropped_progress += 1
                return None
            return self._emit('progress', 'info', 'LRO_PROGRESS', state='RUNNING',
                              detail={'current': current, 'total': total, 'unit': unit})

    def log(self, severity: str, code: str):
        need(severity in LEVELS, 'VERBOSITY_REFUSED')
        with self._lock:
            self._total_logs += 1
            if LEVELS[severity] < LEVELS[self.config.verbosity] or (
                self._total_logs % self.config.log_every_n and LEVELS[severity] < LEVELS['error']
            ):
                self._dropped_logs += 1
                return None
            return self._emit('log', severity, code)

    def reconfigure(self, config: Settings):
        config.checked()
        with self._lock:
            need(not self._closed, 'EVENT_STREAM_CLOSED')
            self.config = config
            self._revisions += 1
            event = self._emit('configuration', 'info', 'OBSERVABILITY_CONFIG_CHANGED', state='ACTIVE', detail={
                'heartbeat_ms': config.heartbeat_ms,
                'log_every_n': config.log_every_n,
                'progress_every_n': config.progress_every_n,
                'verbosity': config.verbosity,
                'stall_after_ms': config.stall_after_ms,
            })
            self._wake.set()
            return event

    def start_heartbeats(self):
        with self._lock:
            need(self._stage_index >= 0 and not self._closed and not self._terminal,
                 'HEARTBEAT_STAGE_REFUSED')
            need(self._thread is None, 'HEARTBEAT_DUPLICATE')
            self._thread = threading.Thread(target=self._pulse, name='btse-lro-heartbeat', daemon=True)
            self._thread.start()

    def _pulse(self):
        while not self._stop.is_set():
            with self._lock:
                interval = self.config.heartbeat_ms / 1000
            changed = self._wake.wait(interval)
            self._wake.clear()
            if self._stop.is_set():
                return
            if changed:
                continue
            try:
                self.heartbeat()
            except EventRefusal:
                return

    def finish(self, outcome: str, *, code: str = 'LRO_TERMINAL'):
        need(outcome in {'SUCCEEDED', 'FAILED', 'CANCELLED', 'HELD', 'INCOMPLETE'},
             'TERMINAL_OUTCOME_REFUSED')
        self._stop.set()
        self._wake.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=2)
        with self._lock:
            need(not self._terminal, 'DUPLICATE_TERMINAL')
            self._terminal = True
            return self._emit('terminal', 'error' if outcome != 'SUCCEEDED' else 'info',
                              code, state=outcome, detail={
                'dropped_logs': self._dropped_logs,
                'dropped_progress': self._dropped_progress,
            })

    def close(self):
        self._stop.set()
        self._wake.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=2)
        with self._lock:
            if self._closed:
                return
            if not self._terminal:
                self.finish('INCOMPLETE', code='LRO_CLOSED_WITHOUT_VERDICT')
            self._file.close()
            self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, _type, _value, _tb):
        self.close()


def validate_stream(path: Path) -> dict[str, Any]:
    """Independently verify one producer's hash-chained, ordered event stream.

    No source can self-authorize by merely writing a claim to this stream.
    """
    path = Path(path)
    need(not path.is_symlink() and path.is_file() and path.stat().st_size <= 16 * 1024 * 1024,
         'EVENT_INPUT_REFUSED')
    prior = GENESIS
    count = 0
    identity = None
    parent_event_sha256 = None
    last_stage = -1
    last_elapsed = -1
    last_hb_elapsed = None
    last_progress_elapsed = None
    terminal = None
    transitions = []
    with path.open('r', encoding='utf-8') as file:
        for line in file:
            need(len(line) <= 4096, 'EVENT_LINE_OVERSIZE')
            row = parse(line)
            need(row.get('schema') == SCHEMA, 'EVENT_SCHEMA_REFUSED')
            frozen = {key: row.get(key) for key in (
                'work_id', 'trace_id', 'attempt_id', 'producer_id', 'manifest_sha256')}
            checked_identity(frozen)
            if identity is None:
                identity = frozen
                parent_event_sha256 = row.get('parent_event_sha256')
                need(type(parent_event_sha256) is str and
                     SHA.fullmatch(parent_event_sha256) is not None, 'PARENT_EVENT_REFUSED')
            need(frozen == identity, 'TRACE_IDENTITY_DRIFT')
            need(row.get('parent_event_sha256') == parent_event_sha256,
                 'PARENT_EVENT_DRIFT')
            need(row.get('scope') == 'HOSTED_FIXTURE_ONLY' and
                 row.get('native_authority') == 'NOT_ADMITTED' and
                 row.get('origin_role') == 'observer', 'AUTHORITY_SPOOF_REFUSED')
            need(type(row.get('sequence')) is int and row['sequence'] == count + 1 and
                 row.get('event_id') == identity['producer_id'] + ':' + str(count + 1),
                 'EVENT_SEQUENCE_REFUSED')
            need(row.get('previous_sha256') == prior, 'EVENT_CHAIN_REFUSED')
            purported = row.pop('event_sha256', None)
            need(type(purported) is str and SHA.fullmatch(purported) is not None and
                 hashlib.sha256(prior.encode('ascii') + canonical(row)).hexdigest() == purported,
                 'EVENT_DIGEST_REFUSED')
            prior = purported
            count += 1
            need(row.get('stage') in STAGES, 'EVENT_STAGE_REFUSED')
            stage = STAGES.index(row['stage'])
            need(stage >= last_stage and stage - last_stage <= 1,
                 'EVENT_STAGE_ORDER_REFUSED')
            last_stage = stage
            ms = row.get('elapsed_ms')
            need(type(ms) is int and ms >= last_elapsed, 'EVENT_CLOCK_REFUSED')
            last_elapsed = ms
            kind = row.get('kind')
            if kind == 'heartbeat':
                if last_hb_elapsed is not None:
                    # No clock-fabricated success: a missing intermediate tick
                    # becomes a diagnostic finding, even if a later tick arrives.
                    need(ms - last_hb_elapsed <= 3 * row.get('heartbeat_interval_ms', 0),
                         'HEARTBEAT_GAP')
                last_hb_elapsed = ms
            elif kind == 'progress':
                last_progress_elapsed = ms
            elif kind == 'transition':
                transitions.append((row['stage'], row['phase'], row.get('state')))
            elif kind == 'terminal':
                need(terminal is None, 'DUPLICATE_TERMINAL')
                terminal = row.get('state')
            need(terminal is None or kind == 'terminal', 'EVENT_AFTER_TERMINAL')
    need(count > 0, 'EMPTY_EVENT_STREAM')
    need(terminal is not None, 'MISSING_TERMINAL')
    return {
        'schema': 'btse-lro-validation/v1',
        'classification': 'HOSTED_TRACE_CONSISTENT_NOT_NATIVE',
        'identity': identity,
        'parent_event_sha256': parent_event_sha256,
        'events': count,
        'last_event_sha256': prior,
        'terminal': terminal,
        'stages_seen': sorted({x[0] for x in transitions}, key=STAGES.index),
        'last_heartbeat_elapsed_ms': last_hb_elapsed,
        'last_progress_elapsed_ms': last_progress_elapsed,
        'native_authorized': False,
    }


def diagnose_live(records: list[dict], now_elapsed_ms: int, *,
                  heartbeat_deadline_ms: int, stall_after_ms: int) -> str:
    """Liveness and progress classification from a *separate* observer clock.

    For a missing terminal, a healthy heartbeat may coexist with a stuck LRO.
    """
    need(type(now_elapsed_ms) is int and type(heartbeat_deadline_ms) is int and
         type(stall_after_ms) is int and heartbeat_deadline_ms > 0 and stall_after_ms > 0,
         'DIAGNOSTIC_ARGUMENT_REFUSED')
    need(len(records) > 0, 'NO_LIVENESS_EVIDENCE')
    if records[-1].get('kind') == 'terminal':
        return 'TERMINAL_' + records[-1].get('state', 'UNKNOWN')
    pulses = [r for r in records if r.get('kind') == 'heartbeat']
    if not pulses or now_elapsed_ms - pulses[-1].get('elapsed_ms', -1) > heartbeat_deadline_ms:
        return 'HEARTBEAT_LOST'
    # A sampled-out progress event must not manufacture a false stall when
    # a heartbeat explicitly reports a fresh last-advance age. Heartbeat
    # still does not prove the underlying work made meaningful progress.
    age = pulses[-1].get('detail', {}).get('age_since_progress_ms')
    if type(age) is int and age >= 0:
        if age + max(0, now_elapsed_ms - pulses[-1].get('elapsed_ms', 0)) > stall_after_ms:
            return 'LIVE_BUT_STALLED'
        return 'LIVE_AND_PROGRESSING'
    advances = [r for r in records if r.get('kind') == 'progress']
    if not advances or now_elapsed_ms - advances[-1].get('elapsed_ms', -1) > stall_after_ms:
        return 'LIVE_BUT_STALLED'
    return 'LIVE_AND_PROGRESSING'
