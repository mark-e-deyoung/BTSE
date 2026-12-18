"""Stage B test fixtures: real socket, real token files, fake engine."""

import tempfile
import threading
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from btse_access import AccessServer
from btse_access import tokens as token_layer
from btse_s1 import builtin_descriptors, descriptor_infohash, synthetic_vantage

T0 = datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc)
DESCRIPTORS = builtin_descriptors()
ALPHA_HASH = descriptor_infohash(DESCRIPTORS[0])
ALL_SCOPES = ("observe", "acquire", "read", "cancel")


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
    return request


class AccessCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = Path(self._tmp.name)
        self.root = base / "store"
        self.tokens_dir = base / "tokens"
        self.socket_path = base / "run" / "btse.sock"
        self.clock = Clock()
        self._servers = []
        self.addCleanup(self._close_all)

    def _close_all(self):
        for server in self._servers:
            try:
                server.close()
            except Exception:
                pass

    def issue(self, subject, scopes=ALL_SCOPES, operator=False,
              ttl_hours=24.0, now=None):
        client_file = Path(self._tmp.name) / \
            f"{subject}-{uuid.uuid4().hex[:12]}.token.json"
        summary = token_layer.issue(
            self.tokens_dir, client_file, subject, set(scopes),
            operator=operator, ttl_hours=ttl_hours, now=now or T0)
        return summary, client_file

    def server(self, engine="fake"):
        made = AccessServer(
            self.root, self.socket_path, self.tokens_dir,
            vantages=[synthetic_vantage(T0)], descriptors=DESCRIPTORS,
            engine=engine, clock=self.clock)
        thread = threading.Thread(target=made.serve_forever, daemon=True)
        thread.start()
        deadline = time.time() + 15
        while not self.socket_path.exists():
            if time.time() > deadline:
                raise RuntimeError("server socket never appeared")
            time.sleep(0.02)
        self._servers.append(made)
        return made
