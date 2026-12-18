"""S1 test fixtures: generated synthetic values only, no network."""

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from btse_s1 import (LocalService, Principal, Refusal, builtin_descriptors,
                     descriptor_infohash, synthetic_vantage)

T0 = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)
DESCRIPTORS = {d["fixture_id"]: d for d in builtin_descriptors()}
ALPHA = DESCRIPTORS["fixture-alpha"]
ALPHA_HASH = descriptor_infohash(ALPHA)
ALICE = Principal("alice", {"observe", "acquire", "read", "cancel"})
BOB = Principal("bob", {"observe", "acquire", "read", "cancel"})
READER = Principal("alice", {"read"})


class Clock:
    def __init__(self):
        self.now = T0

    def __call__(self):
        return self.now

    def advance(self, **kwargs):
        self.now += timedelta(**kwargs)


def observe(key="k-1", infohash=ALPHA_HASH, **overrides):
    request = {"schema": "btse-observe-request/v1", "infohash": infohash,
               "budget_seconds": 30, "idempotency_key": key}
    request.update(overrides)
    return {k: v for k, v in request.items() if v is not ...}


def acquire(key="k-a1", infohash=ALPHA_HASH, **overrides):
    request = {"schema": "btse-acquire-request/v1", "infohash": infohash,
               "idempotency_key": key, "acknowledge_metadata_fetch": True}
    request.update(overrides)
    return {k: v for k, v in request.items() if v is not ...}


class ServiceCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "store"
        self.clock = Clock()
        self._open = []

    def service(self, engine="fake", descriptors=None, vantages=None, **kwargs):
        made = LocalService(
            self.root,
            vantages=[synthetic_vantage(T0)] if vantages is None else vantages,
            descriptors=list(DESCRIPTORS.values()) if descriptors is None
            else descriptors,
            clock=self.clock, engine=engine, **kwargs)
        self._open.append(made)
        self.addCleanup(self._close, made)
        return made

    @staticmethod
    def _close(service):
        try:
            service.close()
        except Exception:
            pass

    def reopen(self, service, **kwargs):
        service.close()
        return self.service(**kwargs)

    def assertRefusal(self, code, callable_, *args, **kwargs):
        with self.assertRaises(Refusal) as caught:
            callable_(*args, **kwargs)
        self.assertEqual(caught.exception.code, code, str(caught.exception))
        return caught.exception
