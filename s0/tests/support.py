"""Shared L0 fixtures.  Every hash and record here is generated test data."""

import copy
import hashlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from btse import Kernel, Principal
from btse.contracts import format_timestamp

START = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)
INFOHASH = hashlib.sha1(b"btse-s0-generated-torrent-1").hexdigest()
OTHER_INFOHASH = hashlib.sha1(b"btse-s0-generated-torrent-2").hexdigest()
MANIFEST_SHA256 = hashlib.sha256(b"btse-s0-generated-info-bytes").hexdigest()

OWNER = Principal("owner", {"observe", "acquire", "read", "cancel"})
OBSERVER = Principal("observer", {"observe", "read"})

FILES = [
    {"index": 0, "size_bytes": 1000, "display_name": "生成ファイル.bin"},
    {"index": 1, "size_bytes": 500, "display_name": "../untrusted name.txt"},
]


class Clock:
    def __init__(self, start=START):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, **kwargs):
        self.now += timedelta(**kwargs)


def vantage(**overrides):
    record = {
        "schema": "btse-vantage/v1",
        "vantage_id": "vantage-a",
        "epoch": 1,
        "gateway_identity": "generated-gateway",
        "policy_domain": "generated-policy",
        "placement": {"kind": "network_namespace", "name": "generated-ns"},
        "network_families": ["ipv4"],
        "protocols": {"dht_udp": True, "peer_tcp": True, "peer_utp": False,
                      "trackers": False, "lsd": False, "upnp": False,
                      "nat_pmp": False},
        "valid_from": format_timestamp(START - timedelta(hours=1)),
        "valid_until": format_timestamp(START + timedelta(days=1)),
        "budgets": {"max_probe_seconds": 60, "max_peers_contacted": 20,
                    "max_concurrent_tasks": 2, "max_torrent_bytes": 10_000,
                    "max_files": 10},
        "attestation": {"method": "generated-fixture",
                        "checked_at": format_timestamp(START),
                        "max_age_seconds": 3600, "ok": True},
        "authorized_by": "owner",
        "authorization_ref": "generated-test-record",
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(record.get(key), dict):
            record[key] = {**record[key], **value}
        else:
            record[key] = value
    return record


def observe_request(key="key-1", **overrides):
    request = {"schema": "btse-observe-request/v1", "infohash": INFOHASH,
               "vantage_id": "vantage-a", "budget_seconds": 30,
               "idempotency_key": key}
    request.update(overrides)
    return {k: v for k, v in request.items() if v is not ...}


def acquire_request(key="key-acquire-1", **overrides):
    request = {"schema": "btse-acquire-request/v1", "infohash": INFOHASH,
               "vantage_id": "vantage-a", "idempotency_key": key,
               "acknowledge_metadata_fetch": True}
    request.update(overrides)
    return {k: v for k, v in request.items() if v is not ...}


def metadata(files=None):
    files = copy.deepcopy(files or FILES)
    total = sum(f["size_bytes"] for f in files)
    return {"manifest_sha256": MANIFEST_SHA256, "total_bytes": total,
            "piece_length": 1024, "piece_count": -(-total // 1024),
            "file_count": len(files), "files": files}


def observation(task, level="EMPTY_SAMPLE", observation_id="obs-1",
                expires_minutes=10, files=None, **overrides):
    record = {
        "schema": "btse-live-observation/v1",
        "observation_id": observation_id,
        "hash_algorithm": "sha1",
        "infohash": task["infohash"],
        "vantage_id": task["vantage_id"],
        "vantage_epoch": task["vantage_epoch"],
        "methods": ["dht_get_peers"],
        "engine": {"name": "generated-fake", "version": "0"},
        "source_sha": hashlib.sha1(b"btse-s0-generated-source").hexdigest(),
        "request_id": "req-generated",
        "principal": task["principal"],
        "started_at": format_timestamp(START),
        "finished_at": format_timestamp(START + timedelta(seconds=5)),
        "expires_at": format_timestamp(START + timedelta(minutes=expires_minutes)),
        "clock_source": "generated-fixture",
        "budget_seconds": task["spec"]["budget_seconds"],
        "elapsed_seconds": 5,
        "work": {"dht_queries": 12, "peers_returned": 0, "peers_contacted": 0,
                 "bytes_in": 100, "bytes_out": 100},
        "evidence_level": level,
        "peers": {"ipv4_count": 0, "ipv6_count": 0},
        "metadata": None,
        "reason_code": None,
    }
    if level in ("PEERS_SEEN", "METADATA_VERIFIED"):
        record["work"]["peers_returned"] = 3
        record["peers"] = {"ipv4_count": 3, "ipv6_count": 0}
    if level == "METADATA_VERIFIED":
        record["methods"] = ["dht_get_peers", "bep9_metadata"]
        record["work"]["peers_contacted"] = 1
        record["metadata"] = metadata(files)
    if level == "POLICY_BLOCKED":
        record["methods"] = []
        record["work"] = {k: 0 for k in record["work"]}
        record["reason_code"] = "vantage_expired"
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(record.get(key), dict):
            record[key] = {**record[key], **value}
        else:
            record[key] = value
    return record


def artifact(task, files=None, **overrides):
    source = copy.deepcopy(files or FILES)
    record = {
        "schema": "btse-staged-artifact/v1",
        "artifact_id": "artifact-1",
        "infohash": task["infohash"],
        "manifest_sha256": MANIFEST_SHA256,
        "files": [{**f,
                   "sha256": hashlib.sha256(
                       f"generated-file-{f['index']}".encode()).hexdigest(),
                   "stored_name": f"{f['index']:06d}"} for f in source],
        "total_verified_bytes": sum(f["size_bytes"] for f in source),
        "vantage_id": task["vantage_id"],
        "vantage_epoch": task["vantage_epoch"],
        "observation_id": task["spec"]["observation_id"],
        "task_id": task["task_id"],
        "started_at": format_timestamp(START),
        "finished_at": format_timestamp(START + timedelta(minutes=1)),
        "verification": {"method": "sha1_pieces+sha256_files",
                         "piece_count": 2, "pieces_verified": 2},
        "landing_id": "landing-generated-1",
        "retention_class": "staged_until_consumer_ack",
        "consumer_ack": None,
    }
    record.update(overrides)
    return record


class KernelCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db = Path(self._tmp.name) / "btse.sqlite3"
        self.clock = Clock()
        self.kernels = []

    def kernel(self, vantages=None, **kwargs):
        made = Kernel(self.db, vantages=[vantage()] if vantages is None else vantages,
                      clock=self.clock, **kwargs)
        self.kernels.append(made)
        self.addCleanup(self._close, made)
        return made

    @staticmethod
    def _close(kernel):
        try:
            kernel.close()
        except Exception:
            pass

    def assertRefusal(self, code, callable_, *args, **kwargs):
        from btse import Refusal
        with self.assertRaises(Refusal) as caught:
            callable_(*args, **kwargs)
        self.assertEqual(caught.exception.code, code, str(caught.exception))
        return caught.exception

    def verified_observation(self, kernel, key="key-obs", files=None,
                             expires_minutes=10):
        task = kernel.admit(OWNER, observe_request(
            key, want_metadata=True))["task"]
        kernel.claim(task["task_id"])
        return kernel.complete(task["task_id"], observation(
            task, "METADATA_VERIFIED", files=files,
            expires_minutes=expires_minutes))
