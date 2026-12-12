#!/usr/bin/env python3
"""Hosted-only instrumentation adapter for the real R62 ingress and provider.

This never acquires an admission lease, invokes a native guest, starts a VPN,
or sends provider/peer traffic. Every operation writes its own immutable event
stream; independent reconciliation validates the ledger and actual receipts.
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import time

from .lifecycle import EventStream, Settings, EventRefusal, checked_identity, validate_stream, need, GENESIS
from rdte.r62 import provider_witness


def _outdir(path: Path) -> Path:
    path = Path(path)
    need(path.is_absolute() and path.is_dir() and not path.is_symlink(), 'OUTPUT_DIR_REFUSED')
    return path


def _child(command: list[str], *, timeout: float = 25.0) -> dict:
    # Deliberately never invokes a shell; no arbitrary command catalog or
    # implicit additional privileges. The caller must pass a known built tool.
    try:
        result = subprocess.run(command, timeout=timeout, check=False,
                                capture_output=True, text=True)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise EventRefusal('OWNED_CHILD_UNAVAILABLE') from exc
    need(result.returncode == 0, 'OWNED_CHILD_FAILED')
    need(len(result.stdout) <= 8192, 'CHILD_OUTPUT_TOO_LARGE')
    try:
        doc = json.loads(result.stdout)
    except (ValueError, UnicodeError) as exc:
        raise EventRefusal('CHILD_RECEIPT_INVALID') from exc
    need(type(doc) is dict, 'CHILD_RECEIPT_NOT_OBJECT')
    return doc


def run_ingress(binary: Path, source: Path, workspace: Path, outdir: Path, identity: dict,
                content_sha256: str, config: Settings, *, fixture_latency_ms: int = 0) -> dict:
    """Observed real Go CLI copy and independently checked readback, not native ingress."""
    identity = checked_identity(identity)
    outdir = _outdir(outdir)
    binary = Path(binary)
    source = Path(source)
    workspace = Path(workspace)
    need(binary.is_absolute() and binary.is_file() and not binary.is_symlink()
         and binary.name == 'btse-r62-ingress', 'GO_TOOL_REFUSED')
    need(0 <= fixture_latency_ms <= 2000, 'LATENCY_FIXTURE_REFUSED')
    need(len(content_sha256) == 64 and all(c in '0123456789abcdef' for c in content_sha256),
         'SOURCE_DIGEST_REFUSED')
    path = outdir / 'ingress-events.jsonl'
    with EventStream(path, dict(identity, producer_id='ingress-hosted'), config) as writer:
        try:
            writer.transition('admission', 'screen', 'FIXTURE_ALLOWED')
            writer.log('debug', 'NATIVE_ADMISSION_HELD')
            writer.transition('dispatch', 'bounded_claim', 'DISPATCHED')
            writer.transition('execution', 'copy', 'RUNNING')
            writer.start_heartbeats()
            if fixture_latency_ms:
                time.sleep(fixture_latency_ms / 1000)
            argv = [str(binary), '--source', str(source), '--workspace', str(workspace),
                    '--attempt', identity['attempt_id'], '--sha256', content_sha256,
                    '--manifest-sha256', identity['manifest_sha256'], '--max-bytes', '4096']
            receipt = _child(argv)
            need(receipt.get('classification') == 'HOSTED_FIXTURE_ONLY' and
                 receipt.get('sha256') == content_sha256 and
                 receipt.get('manifest_sha256') == identity['manifest_sha256'] and
                 receipt.get('attempt') == identity['attempt_id'] and
                 receipt.get('native_executed') is False and
                 receipt.get('provider_admitted') is False and
                 receipt.get('apply_authorized') is False, 'INGRESS_CLAIM_REFUSED')
            writer.progress(1, 2)
            writer.transition('execution', 'readback', 'RUNNING')
            reread = _child(argv + ['--verify-only'])
            need(reread.get('idempotent') is True and
                 reread.get('sha256') == receipt['sha256'] and
                 reread.get('manifest_sha256') == receipt['manifest_sha256'] and
                 reread.get('bytes') == receipt.get('bytes'), 'INGRESS_READBACK_REFUSED')
            writer.progress(2, 2)
            writer.transition('reconciliation', 'receipt', 'VERIFIED')
            writer.finish('SUCCEEDED')
        except Exception:
            if not writer._terminal:
                writer.finish('FAILED', code='INGRESS_OBSERVATION_FAILED')
            raise
    report = validate_stream(path)
    return {'trace': report, 'receipt': receipt, 'readback': reread,
            'classification': 'HOSTED_INGRESS_OBSERVED_NOT_NATIVE'}


def run_provider(endpoint: str, context: dict, outdir: Path, identity: dict,
                 config: Settings, *, fixture_latency_ms: int = 0,
                 caused_by_sha256: str = GENESIS) -> dict:
    """Observed real read-only R62 loopback RPC provider, not native TrueNAS DDP."""
    identity = checked_identity(identity)
    outdir = _outdir(outdir)
    need(0 <= fixture_latency_ms <= 2000, 'LATENCY_FIXTURE_REFUSED')
    need(context.get('attempt') == identity['attempt_id'] and
         context.get('manifest_sha256') == identity['manifest_sha256'],
         'PROVIDER_CONTEXT_IDENTITY_REFUSED')
    path = outdir / 'provider-events.jsonl'
    with EventStream(path, dict(identity, producer_id='provider-hosted'), config,
                     parent_event_sha256=caused_by_sha256) as writer:
        try:
            writer.transition('admission', 'screen', 'FIXTURE_ALLOWED')
            writer.log('debug', 'NATIVE_ADMISSION_HELD')
            writer.transition('dispatch', 'readonly', 'DISPATCHED')
            writer.transition('execution', 'probe', 'RUNNING')
            writer.start_heartbeats()
            if fixture_latency_ms:
                time.sleep(fixture_latency_ms / 1000)

            class TracedReader(provider_witness.LoopbackObservation):
                PHASES = {'system.version': 'system-version',
                          'app.query': 'app-query', 'filesystem.stat': 'storage-stat',
                          'core.get_jobs': 'job-readback'}

                def call(self, method, params):
                    writer.transition('execution', self.PHASES[method], 'RUNNING')
                    result = super().call(method, params)
                    writer.progress(len(self.methods), 4)
                    return result

            receipt = provider_witness.evaluate(context, TracedReader(endpoint))
            need(receipt.get('classification') == 'HOSTED_MODEL_ONLY_NOT_NATIVE' and
                 receipt.get('authority_satisfied') is False and
                 receipt.get('native_executed') is False, 'PROVIDER_CLAIM_REFUSED')
            writer.transition('reconciliation', 'receipt', 'VERIFIED')
            writer.finish('SUCCEEDED')
        except Exception:
            if not writer._terminal:
                writer.finish('FAILED', code='PROVIDER_OBSERVATION_FAILED')
            raise
    report = validate_stream(path)
    return {'trace': report, 'receipt': receipt,
            'classification': 'HOSTED_PROVIDER_OBSERVED_NOT_NATIVE'}


def correlate(ingress_report: dict, provider_report: dict) -> dict:
    a, b = ingress_report['trace']['identity'], provider_report['trace']['identity']
    keys = ('work_id', 'trace_id', 'attempt_id', 'manifest_sha256')
    need(all(a[k] == b[k] for k in keys), 'CROSS_COMPONENT_IDENTITY_MISMATCH')
    need(a['producer_id'] != b['producer_id'], 'DUPLICATE_PRODUCER')
    need(provider_report['trace'].get('parent_event_sha256') ==
         ingress_report['trace']['last_event_sha256'], 'CAUSAL_HANDOFF_MISSING')
    need(ingress_report['trace']['terminal'] == provider_report['trace']['terminal'] == 'SUCCEEDED',
         'CROSS_COMPONENT_NON_SUCCESS')
    return {
        'schema': 'btse-r63-cross-component-reconciliation/v1',
        'classification': 'HOSTED_TRACE_CORRELATED_NOT_NATIVE',
        'work_id': a['work_id'], 'trace_id': a['trace_id'],
        'attempt_id': a['attempt_id'], 'manifest_sha256': a['manifest_sha256'],
        'producers': [a['producer_id'], b['producer_id']],
        'evidence_hashes': [ingress_report['trace']['last_event_sha256'],
                            provider_report['trace']['last_event_sha256']],
        'native_authorized': False,
    }
