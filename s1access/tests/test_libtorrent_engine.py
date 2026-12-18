"""Libtorrent adapter tests with a STUBBED libtorrent module.

These run with no libtorrent installed: a stub module is placed in
sys.modules before the adapter's lazy import resolves it.  The stub
faithfully reproduces the libtorrent 2.0 binding shapes that bit the
S2 spike -- above all, ``peers`` / ``num_peers`` on the
dht_get_peers_reply alert and ``metadata`` on torrent_info are
METHODS, not attributes.  Real-libtorrent behaviour is proven only by
the public GHA end-to-end run; these tests pin the adapter's config
shape, alert extraction, evidence discipline, and refusal paths.
"""

from __future__ import annotations

import hashlib
import sys
import tempfile
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

# --------------------------------------------------------------------------
# The stub libtorrent module
# --------------------------------------------------------------------------

RAW_INFO = (b"d6:lengthi16777216e4:name11:payload.bin"
            b"12:piece lengthi16384e6:pieces20:" + b"\x00" * 20 + b"e")
TORRENT_INFOHASH = hashlib.sha1(RAW_INFO).hexdigest()

STUB = {"sessions": [], "peers": [("127.0.0.1", 41001)], "reply": True,
        "has_metadata": True}


def _reset_stub():
    STUB["sessions"] = []
    STUB["peers"] = [("127.0.0.1", 41001)]
    STUB["reply"] = True
    STUB["has_metadata"] = True


class _Alert:
    """dht_get_peers_reply with the 2.0 method-form accessors."""

    def what(self):
        return "dht_get_peers_reply"

    def message(self):
        return "incoming dht get_peers reply"

    def peers(self):  # a METHOD in the real bindings
        return list(STUB["peers"])

    def num_peers(self):  # also a method
        return len(STUB["peers"])


class _FileStorage:
    def file_path(self, index):
        return "fixture/payload.bin"

    def file_size(self, index):
        return 16_777_216

    def num_files(self):
        return 1


class _TorrentInfo:
    def metadata(self):  # a METHOD in the real bindings
        return RAW_INFO

    def total_size(self):
        return 16_777_216

    def piece_length(self):
        return 16384

    def num_pieces(self):
        return 1024

    def num_files(self):
        return 1

    def files(self):
        return _FileStorage()


class _Handle:
    def __init__(self, session, params):
        self._session = session
        self.params = params
        self.connected = []

    def connect_peer(self, peer):
        self.connected.append(peer)
        self._session.calls.append(("connect_peer", peer))

    def status(self):
        return SimpleNamespace(
            has_metadata=STUB["has_metadata"],
            total_payload_download=0, total_payload_upload=0)

    def torrent_file(self):
        return _TorrentInfo()


class _Session:
    def __init__(self, settings):
        self.settings = settings
        self.calls = []
        self.nodes = []
        self.handles = []
        self._alert_pending = False
        STUB["sessions"].append(self)

    def add_dht_node(self, node):
        self.nodes.append(node)
        self.calls.append(("add_dht_node", node))

    def dht_get_peers(self, infohash):
        self.calls.append(("dht_get_peers", infohash))
        if STUB["reply"]:
            self._alert_pending = True

    def dht_announce(self, *args):  # must never be called by the adapter
        self.calls.append(("dht_announce", args))

    def pop_alerts(self):
        if self._alert_pending:
            self._alert_pending = False
            return [_Alert()]
        return []

    def add_torrent(self, params):
        handle = _Handle(self, params)
        self.handles.append(handle)
        self.calls.append(("add_torrent", params))
        return handle

    def remove_torrent(self, handle):
        self.calls.append(("remove_torrent", handle))

    def status(self):
        return SimpleNamespace(total_download=1500, total_upload=900,
                               dht_nodes=2)


class _AddTorrentParams:
    pass


def _make_stub_module():
    lt = types.ModuleType("libtorrent")
    lt.version = "2.0.12.0-stub"
    lt.session = _Session
    lt.add_torrent_params = _AddTorrentParams
    lt.sha1_hash = lambda data: data
    lt.info_hash_t = lambda h: ("info_hash_t", h)
    lt.enc_policy = SimpleNamespace(pe_disabled=0)
    lt.enc_level = SimpleNamespace(pe_plaintext=1)
    lt.alert = SimpleNamespace(category_t=SimpleNamespace(
        error_notification=1, peer_notification=2, status_notification=4,
        tracker_notification=8, dht_notification=16,
        dht_operation_notification=32, connect_notification=64,
        port_mapping_notification=128))
    lt.torrent_flags = SimpleNamespace(
        default_flags=1, paused=2, upload_mode=4, default_dont_download=8,
        disable_dht=16, disable_lsd=32, disable_pex=64)
    keys = ["listen_interfaces", "listen_system_port_fallback", "enable_dht",
            "enable_lsd", "enable_upnp", "enable_natpmp",
            "dht_bootstrap_nodes", "dht_read_only", "dht_announce_interval",
            "dht_restrict_routing_ips", "dht_restrict_search_ips",
            "dht_ignore_dark_internet", "dht_extended_routing_table",
            "dht_enforce_node_id", "dht_privacy_lookups",
            "enable_incoming_utp", "enable_outgoing_utp",
            "enable_incoming_tcp", "enable_outgoing_tcp",
            "enable_ip_notifier", "announce_crypto_support",
            "allow_multiple_connections_per_ip", "alert_queue_size",
            "connections_limit", "peer_connect_timeout", "user_agent",
            "in_enc_policy", "out_enc_policy", "allowed_enc_level",
            "alert_mask"]
    lt.default_settings = lambda: {k: None for k in keys}
    return lt


sys.modules.setdefault("libtorrent", _make_stub_module())
sys.modules["libtorrent"] = _make_stub_module()

from btse_access.libtorrent_engine import (LibtorrentEngine,  # noqa: E402
                                           extract_peers)
from btse_s1 import (LocalService, Principal, Refusal,  # noqa: E402
                     builtin_descriptors, descriptor_infohash,
                     synthetic_vantage)

ALPHA = builtin_descriptors()[0]
SYNTH = descriptor_infohash(ALPHA)
ALICE = Principal("alice", frozenset({"observe", "acquire", "read", "cancel"}))
BINDINGS = {SYNTH: {"torrent_infohash": TORRENT_INFOHASH,
                    "dht_nodes": [["127.0.0.1", 41001],
                                  ["127.0.0.1", 41002]]}}


def _engine(bindings=None):
    return LibtorrentEngine(BINDINGS if bindings is None else bindings,
                            listen_port=41003, bootstrap_seconds=0.2,
                            attempt_window=0.5, max_attempts=3)


class _ServiceCase(unittest.TestCase):
    def setUp(self):
        _reset_stub()
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        now = datetime.now(timezone.utc)
        self.engine = _engine()
        self.service = LocalService(
            Path(self._tmp.name) / "store",
            vantages=[synthetic_vantage(now)], descriptors=[ALPHA],
            engine="libtorrent", engine_obj=self.engine)
        self.addCleanup(self.service.close)

    def admit_observe(self, want_metadata=True, key="t-1"):
        request = {"schema": "btse-observe-request/v1", "infohash": SYNTH,
                   "budget_seconds": 30, "idempotency_key": key,
                   "want_metadata": want_metadata}
        return self.service.admit(ALICE, request)["task"]


class TestAlertExtraction(unittest.TestCase):
    def test_method_form_peers_extracted_as_tuples(self):
        peers = extract_peers(_Alert())
        self.assertEqual(peers, [("127.0.0.1", 41001)])
        self.assertIsInstance(peers[0], tuple)

    def test_string_forms_normalised_to_tuples(self):
        class StringAlert:
            peers = ["127.0.0.1:41001", "('127.0.0.1', 41002)"]
        self.assertEqual(extract_peers(StringAlert()),
                         [("127.0.0.1", 41001), ("127.0.0.1", 41002)])

    def test_missing_peers_attribute_is_empty(self):
        self.assertEqual(extract_peers(SimpleNamespace()), [])


class TestBindingValidation(unittest.TestCase):
    def test_nonloopback_dht_node_rejected(self):
        with self.assertRaises(ValueError):
            LibtorrentEngine({SYNTH: {
                "torrent_infohash": TORRENT_INFOHASH,
                "dht_nodes": [["192.0.2.1", 41001]]}})

    def test_bad_torrent_infohash_rejected(self):
        with self.assertRaises(ValueError):
            LibtorrentEngine({SYNTH: {
                "torrent_infohash": "not-hex",
                "dht_nodes": [["127.0.0.1", 41001]]}})


class TestProtectedObserve(_ServiceCase):
    def test_end_to_end_metadata_verified(self):
        task = self.admit_observe()
        done = self.service.run_next()
        self.assertEqual(done["state"], "VERIFIED")
        read = self.service.read(ALICE, task["task_id"])
        record = read["result"]
        self.assertEqual(record["evidence_level"], "METADATA_VERIFIED")
        self.assertEqual(record["engine"]["name"], "btse-libtorrent-adapter")
        self.assertEqual(record["infohash"], SYNTH)
        self.assertEqual(record["work"]["peers_returned"], 1)
        self.assertEqual(record["work"]["peers_contacted"], 1)
        self.assertGreaterEqual(record["work"]["dht_queries"], 1)
        metadata = record["metadata"]
        self.assertEqual(metadata["manifest_sha256"],
                         hashlib.sha256(RAW_INFO).hexdigest())
        self.assertEqual(metadata["total_bytes"], 16_777_216)
        self.assertEqual(metadata["piece_count"], 1024)
        session = STUB["sessions"][-1]
        handle = session.handles[-1]
        # Payload invariants: counters stayed at zero, and the only peer
        # contact was the DHT-discovered loopback endpoint, as a tuple.
        status = handle.status()
        self.assertEqual(status.total_payload_download, 0)
        self.assertEqual(status.total_payload_upload, 0)
        self.assertEqual(handle.connected, [("127.0.0.1", 41001)])

    def test_protected_session_settings_and_flags(self):
        self.admit_observe()
        self.service.run_next()
        settings = STUB["sessions"][-1].settings
        self.assertTrue(settings["dht_read_only"])
        self.assertFalse(settings["enable_incoming_tcp"])
        self.assertTrue(settings["enable_dht"])
        self.assertFalse(settings["enable_lsd"])
        self.assertFalse(settings["enable_upnp"])
        self.assertFalse(settings["enable_natpmp"])
        self.assertFalse(settings["enable_incoming_utp"])
        self.assertFalse(settings["enable_outgoing_utp"])
        self.assertEqual(settings["dht_bootstrap_nodes"], "")
        self.assertTrue(settings["listen_interfaces"]
                        .startswith("127.0.0.1:"))
        self.assertEqual(self.engine.last_probe_flags,
                         ["upload_mode", "default_dont_download",
                          "disable_dht", "disable_lsd", "disable_pex"])
        session = STUB["sessions"][-1]
        called = [name for name, *_ in session.calls]
        self.assertNotIn("dht_announce", called)
        self.assertEqual(session.nodes,
                         [("127.0.0.1", 41001), ("127.0.0.1", 41002)])

    def test_peers_seen_when_metadata_not_wanted(self):
        task = self.admit_observe(want_metadata=False)
        self.service.run_next()
        record = self.service.read(ALICE, task["task_id"])["result"]
        self.assertEqual(record["evidence_level"], "PEERS_SEEN")
        self.assertEqual(record["work"]["peers_contacted"], 0)
        self.assertIsNone(record["metadata"])
        session = STUB["sessions"][-1]
        self.assertEqual(session.handles, [])  # no torrent was ever added

    def test_empty_sample_when_reply_has_no_peers(self):
        STUB["peers"] = []
        task = self.admit_observe()
        self.service.run_next()
        record = self.service.read(ALICE, task["task_id"])["result"]
        self.assertEqual(record["evidence_level"], "EMPTY_SAMPLE")
        self.assertEqual(record["work"]["peers_returned"], 0)

    def test_timeout_unknown_when_no_reply(self):
        STUB["reply"] = False
        task = self.admit_observe()
        self.service.run_next()
        record = self.service.read(ALICE, task["task_id"])["result"]
        self.assertEqual(record["evidence_level"], "TIMEOUT_UNKNOWN")
        self.assertEqual(record["reason_code"], "adapter_dht_timeout")

    def test_nonloopback_peers_filtered(self):
        STUB["peers"] = [("192.0.2.1", 41001), ("127.0.0.1", 41001)]
        task = self.admit_observe()
        self.service.run_next()
        record = self.service.read(ALICE, task["task_id"])["result"]
        self.assertEqual(record["work"]["peers_returned"], 1)
        handle = STUB["sessions"][-1].handles[-1]
        self.assertEqual(handle.connected, [("127.0.0.1", 41001)])


class TestRefusalPaths(_ServiceCase):
    def test_unregistered_infohash_refused_at_admission(self):
        request = {"schema": "btse-observe-request/v1",
                   "infohash": "0" * 40, "budget_seconds": 30,
                   "idempotency_key": "nope", "want_metadata": True}
        with self.assertRaises(Refusal) as caught:
            self.service.admit(ALICE, request)
        self.assertEqual(caught.exception.code, "POLICY_BLOCKED")
        self.assertEqual(caught.exception.reason,
                         "synthetic_fixture_required")
        self.assertEqual(STUB["sessions"], [])  # engine never ran

    def test_missing_binding_fails_closed_unknown(self):
        self.engine._bindings = {}
        task = self.admit_observe()
        with self.assertRaises(Exception):
            self.service.run_next()
        read = self.service.read(ALICE, task["task_id"])
        self.assertEqual(read["state"], "UNKNOWN")
        self.assertEqual(STUB["sessions"], [])  # no session was created

    def test_acquire_execute_rejected(self):
        engine = _engine()
        engine.bind(SimpleNamespace())
        with self.assertRaises(RuntimeError):
            engine.execute({"intent": "acquire", "infohash": SYNTH})


if __name__ == "__main__":
    unittest.main()
