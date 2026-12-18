"""A real libtorrent engine behind the BTSE access layer (observe only).

This adapter implements the same ``execute(task)`` interface the fake and
refusing engines implement, so the S0 kernel, the S1 service, and the
btse-access/v1 wire see no difference except the engine name.  It runs
exactly the configuration the S2 spike proved on the free public GHA
tier (Stage C, run 4, libtorrent 2.0.12.0):

* ``dht_read_only`` on -- the probe never sends ``announce_peer`` and
  never stores or serves peers (read-only is precisely the no-store
  guarantee, and it does not cost discovery);
* ``enable_incoming_tcp`` off, uTP off both ways, LSD / UPnP / NAT-PMP
  off, no trackers, ``dht_bootstrap_nodes`` empty;
* the probe torrent carries ``upload_mode`` + ``default_dont_download``
  + ``disable_dht`` / ``disable_lsd`` / ``disable_pex`` -- BEP9 metadata
  only, zero payload by construction;
* DHT bootstrap nodes come only from the operator's binding table and
  must be loopback endpoints; discovered peers are filtered to
  loopback before any contact.  Synthetic fixtures only, inside one
  isolated namespace: no real infohash, tracker, public bootstrap, or
  external contact exists in this configuration.

Bindings are the bridge the S1 policy requires: S1 admits only
synthetic-descriptor-derived infohashes (unregistered hashes are
refused at admission, before this engine ever runs), and the operator's
binding table maps each admitted synthetic infohash to the generated
fixture torrent it stands for -- its real torrent infohash plus the
namespace-local DHT nodes that announce it.  A claimed task with no
binding fails closed (the kernel marks it UNKNOWN, never retried).

Alert extraction (the run-3/run-4 lesson): in the libtorrent 2.0
Python bindings, ``peers`` and ``num_peers`` on
``dht_get_peers_reply_alert`` are *methods*.  Iterating the bound
method raises ``'method' object is not iterable`` and silently drops
peers that were in fact delivered.  Extraction here is callable-aware
and keeps peer endpoints as ``(ip, port)`` tuples end to end -- the
run-4 harness stringified them and broke its own target parsing; this
adapter never stringifies a peer it may later dial.

``libtorrent`` is imported lazily, inside ``execute`` only, so the
access layer imports and serves the fake/refusing engines on hosts
with no libtorrent installed, and unit tests can stub the module.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import time
from datetime import timedelta
from pathlib import Path

from . import _s1  # noqa: F401  (locates the S1 library first)
from btse_s1._s0 import format_timestamp

ENGINE_NAME = "btse-libtorrent-adapter"
_SOURCE_SHA = hashlib.sha1(b"btse-libtorrent-adapter/v1").hexdigest()
_LOOPBACK_IPS = {"127.0.0.1", "::1"}
_HEX40 = set("0123456789abcdef")


def _value(obj, name, default=None):
    """Attribute-or-method access: bindings differ per attribute."""
    value = getattr(obj, name, default)
    return value() if callable(value) else value


def _normalise_peer(item):
    """One alert peer -> (ip, port) tuple, or None if unparseable.

    Accepts the tuple/list form the bindings return, an object with
    ip/port attributes, and (defensively) the string forms -- but the
    return is always a real tuple, never a stringified endpoint.
    """
    if isinstance(item, (tuple, list)) and len(item) == 2:
        return (str(item[0]), int(item[1]))
    ip = getattr(item, "ip", None)
    port = getattr(item, "port", None)
    if ip is not None and port is not None:
        return (str(_value(item, "ip")), int(_value(item, "port")))
    if isinstance(item, str):
        text = item.strip().strip("()").replace(",", " ")
        parts = text.split()
        if len(parts) == 2:  # "('127.0.0.1', 41001)" after cleanup
            return (parts[0].strip("'\""), int(parts[1]))
        if ":" in text:  # "127.0.0.1:41001"
            host, _, port = text.rpartition(":")
            return (host.strip("'\""), int(port))
    return None


def extract_peers(alert) -> list:
    """Peers from a dht_get_peers_reply alert, as (ip, port) tuples.

    Callable-aware: in the libtorrent 2.0 bindings ``peers`` is a
    method (``peers()``); treating it as an iterable silently loses
    every peer (S2 run 3).  Genuine extraction failures return [].
    """
    raw = getattr(alert, "peers", None)
    if callable(raw):
        raw = raw()
    peers = []
    for item in raw or []:
        peer = _normalise_peer(item)
        if peer is not None:
            peers.append(peer)
    return peers


def _validate_binding(infohash, binding) -> dict:
    if not isinstance(binding, dict):
        raise ValueError("binding must be an object")
    torrent_infohash = binding.get("torrent_infohash")
    if not isinstance(torrent_infohash, str) \
            or len(torrent_infohash) != 40 \
            or any(c not in _HEX40 for c in torrent_infohash):
        raise ValueError(f"binding for {infohash}: torrent_infohash must "
                         "be 40 lowercase hex")
    nodes = []
    for node in binding.get("dht_nodes") or []:
        ip, port = str(node[0]), int(node[1])
        if ip not in _LOOPBACK_IPS:
            raise ValueError(f"binding for {infohash}: DHT node {ip} is "
                             "not loopback; this adapter contacts "
                             "namespace-local nodes only")
        nodes.append((ip, port))
    if not nodes:
        raise ValueError(f"binding for {infohash}: at least one "
                         "namespace-local DHT node is required")
    return {"torrent_infohash": torrent_infohash, "dht_nodes": nodes}


class LibtorrentEngine:
    """Protected-configuration libtorrent probe for observe tasks."""

    def __init__(self, bindings, listen_port: int = 41003, save_root=None,
                 bootstrap_seconds: float = 3.0,
                 attempt_window: float = 10.0, max_attempts: int = 3):
        self._bindings = {key: _validate_binding(key, value)
                          for key, value in dict(bindings).items()}
        self._listen_port = int(listen_port)
        self._save_root = Path(save_root) if save_root else None
        self._bootstrap_seconds = float(bootstrap_seconds)
        self._attempt_window = float(attempt_window)
        self._max_attempts = int(max_attempts)
        self._service = None
        # Introspection for tests and operator receipts: the settings of
        # the most recent session, exactly as passed to lt.session().
        self.last_session_settings: dict | None = None
        self.last_probe_flags: list | None = None

    @classmethod
    def from_config(cls, config_path) -> "LibtorrentEngine":
        config = json.loads(Path(config_path).read_text(encoding="utf-8"))
        return cls(config["bindings"],
                   listen_port=config.get("listen_port", 41003),
                   save_root=config.get("save_root"))

    def bind(self, service) -> None:
        self._service = service

    # -- session construction (protected configuration) -------------------

    def _settings(self, lt) -> dict:
        settings = {
            "listen_interfaces": f"127.0.0.1:{self._listen_port}",
            "listen_system_port_fallback": False,
            "enable_dht": True,
            "enable_lsd": False,
            "enable_upnp": False,
            "enable_natpmp": False,
            "dht_bootstrap_nodes": "",
            "dht_read_only": True,
            "dht_announce_interval": 900,
            "dht_restrict_routing_ips": False,
            "dht_restrict_search_ips": False,
            "dht_ignore_dark_internet": False,
            "dht_extended_routing_table": False,
            "dht_enforce_node_id": False,
            "dht_privacy_lookups": False,
            "enable_incoming_utp": False,
            "enable_outgoing_utp": False,
            "enable_incoming_tcp": False,
            "enable_outgoing_tcp": True,
            "enable_ip_notifier": False,
            "announce_crypto_support": False,
            "allow_multiple_connections_per_ip": True,
            "alert_queue_size": 10000,
            "connections_limit": 50,
            "peer_connect_timeout": 5,
            "user_agent": "btse-engine-adapter",
        }
        if hasattr(lt, "enc_policy") and hasattr(lt, "enc_level"):
            settings["in_enc_policy"] = int(lt.enc_policy.pe_disabled)
            settings["out_enc_policy"] = int(lt.enc_policy.pe_disabled)
            settings["allowed_enc_level"] = int(lt.enc_level.pe_plaintext)
        if hasattr(lt, "alert"):
            mask = 0
            for name in ("error_notification", "peer_notification",
                         "status_notification", "tracker_notification",
                         "dht_notification", "dht_operation_notification",
                         "connect_notification",
                         "port_mapping_notification"):
                mask |= int(getattr(lt.alert.category_t, name, 0))
            settings["alert_mask"] = mask
        if hasattr(lt, "default_settings"):
            known = lt.default_settings()
            settings = {k: v for k, v in settings.items() if k in known}
        self.last_session_settings = dict(settings)
        return settings

    def _probe_flags(self, lt) -> int:
        flags = int(lt.torrent_flags.default_flags) \
            & ~int(lt.torrent_flags.paused)
        names = []
        for name in ("upload_mode", "default_dont_download", "disable_dht",
                     "disable_lsd", "disable_pex"):
            if hasattr(lt.torrent_flags, name):
                flags |= int(getattr(lt.torrent_flags, name))
                names.append(name)
        self.last_probe_flags = names
        return flags

    # -- alert pumping ------------------------------------------------------

    @staticmethod
    def _pump(session, state) -> None:
        for alert in session.pop_alerts():
            if _value(alert, "what") == "dht_get_peers_reply":
                state["reply_seen"] = True
                for peer in extract_peers(alert):
                    if peer[0] in _LOOPBACK_IPS:
                        state["peers"].add(peer)

    def _wait(self, session, state, seconds, done=None) -> bool:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self._pump(session, state)
            if done is not None and done():
                return True
            time.sleep(0.05)
        self._pump(session, state)
        return bool(done is not None and done())

    # -- the engine interface ----------------------------------------------

    def execute(self, task: dict) -> dict:
        if self._service is None:
            raise RuntimeError("libtorrent engine is not bound to a service")
        if task["intent"] != "observe":
            raise RuntimeError("libtorrent adapter serves observe tasks "
                               "only; acquisition is not admitted here")
        binding = self._bindings.get(task["infohash"])
        if binding is None:
            raise RuntimeError("no fixture binding for this synthetic "
                               "infohash; failing closed")
        descriptor = self._service._descriptor_for(task["infohash"],
                                                   task["principal"])
        if descriptor is None:
            raise RuntimeError("no synthetic descriptor for claimed task")
        budgets = self._service._vantage_budgets(task["vantage_id"])
        max_contact = budgets.get("max_peers_contacted", 0)

        import libtorrent as lt  # lazy: see module docstring

        started = self._service._clock()
        budget = task["spec"]["budget_seconds"]
        deadline = time.monotonic() + max(1.0, budget - 1.0)
        torrent_infohash = binding["torrent_infohash"]
        infohash_bytes = bytes.fromhex(torrent_infohash)
        state = {"reply_seen": False, "peers": set()}
        queries = 0
        peers_contacted = 0
        metadata = None
        methods: list[str] = []
        session = None
        handle = None
        save_dir = None
        bytes_start = (0, 0)
        bytes_end = (0, 0)
        try:
            session = lt.session(self._settings(lt))
            for node in binding["dht_nodes"]:
                session.add_dht_node(node)
            status = session.status()
            bytes_start = (int(_value(status, "total_download", 0) or 0),
                           int(_value(status, "total_upload", 0) or 0))
            self._wait(session, state,
                       min(self._bootstrap_seconds,
                           max(0.0, deadline - time.monotonic())))

            # -- DHT discovery through the session alert path -------------
            methods.append("dht_get_peers")
            attempts = 0
            while attempts < self._max_attempts and not state["peers"] \
                    and time.monotonic() < deadline:
                session.dht_get_peers(lt.sha1_hash(infohash_bytes))
                queries += 1
                attempts += 1
                window = min(self._attempt_window,
                             max(0.0, deadline - time.monotonic()))
                self._wait(session, state, window,
                           done=lambda: bool(state["peers"]))
            peers = sorted(state["peers"])

            # -- BEP9 metadata from a DHT-discovered peer -----------------
            if peers and task["spec"]["want_metadata"] and max_contact >= 1:
                methods.append("bep9_metadata")
                save_dir = tempfile.mkdtemp(prefix="btse-adapter-",
                                            dir=self._save_root)
                atp = lt.add_torrent_params()
                atp.info_hashes = lt.info_hash_t(lt.sha1_hash(infohash_bytes))
                atp.save_path = save_dir
                atp.flags = self._probe_flags(lt)
                handle = session.add_torrent(atp)
                for peer in peers[:max_contact]:
                    handle.connect_peer(peer)
                    peers_contacted += 1
                    got = self._wait(
                        session, state,
                        max(0.0, deadline - time.monotonic()),
                        done=lambda: bool(_value(handle.status(),
                                                 "has_metadata", False)))
                    if got:
                        break
                if handle is not None and _value(handle.status(),
                                                 "has_metadata", False):
                    metadata = self._metadata(handle, torrent_infohash)
            status = session.status()
            bytes_end = (int(_value(status, "total_download", 0) or 0),
                         int(_value(status, "total_upload", 0) or 0))
        finally:
            if session is not None and handle is not None:
                try:
                    session.remove_torrent(handle)
                except Exception:
                    pass
            session = None
            if save_dir is not None:
                shutil.rmtree(save_dir, ignore_errors=True)

        finished = self._service._clock()
        elapsed = (finished - started).total_seconds()
        peers = sorted(state["peers"])
        ipv4 = sum(1 for ip, _ in peers if ":" not in ip)
        record = {
            "schema": "btse-live-observation/v1",
            "observation_id": f"lt-obs-{task['task_id'][:32]}",
            "hash_algorithm": "sha1", "infohash": task["infohash"],
            "vantage_id": task["vantage_id"],
            "vantage_epoch": task["vantage_epoch"],
            "methods": methods,
            "engine": {"name": ENGINE_NAME, "version": str(lt.version)},
            "source_sha": _SOURCE_SHA,
            "request_id": f"req-{task['task_id'][:16]}",
            "principal": task["principal"],
            "started_at": format_timestamp(started),
            "finished_at": format_timestamp(finished),
            "expires_at": format_timestamp(finished + timedelta(seconds=600)),
            "clock_source": "adapter-wall-clock",
            "budget_seconds": budget,
            "elapsed_seconds": elapsed,
            "work": {"dht_queries": queries,
                     "peers_returned": len(peers),
                     "peers_contacted": peers_contacted,
                     "bytes_in": max(0, bytes_end[0] - bytes_start[0]),
                     "bytes_out": max(0, bytes_end[1] - bytes_start[1])},
            "evidence_level": "TIMEOUT_UNKNOWN",
            "peers": {"ipv4_count": ipv4,
                      "ipv6_count": len(peers) - ipv4},
            "metadata": metadata,
            "reason_code": None,
        }
        if metadata is not None:
            record["evidence_level"] = "METADATA_VERIFIED"
        elif peers and peers_contacted == 0:
            record["evidence_level"] = "PEERS_SEEN"
            record["methods"] = ["dht_get_peers"]
        elif not peers and state["reply_seen"]:
            record["evidence_level"] = "EMPTY_SAMPLE"
            record["methods"] = ["dht_get_peers"]
        else:
            record["reason_code"] = "adapter_metadata_timeout" \
                if peers_contacted else "adapter_dht_timeout"
            if peers_contacted == 0:
                record["methods"] = ["dht_get_peers"]
        return record

    @staticmethod
    def _metadata(handle, torrent_infohash: str):
        """BEP9 result -> the observation metadata block, SHA-1 judged.

        Returns None unless the raw info bytes hash to the fixture's
        torrent infohash; anything else is not metadata verification.
        """
        ti = handle.torrent_file()
        raw = None
        for name in ("metadata", "info_section"):
            value = getattr(ti, name, None)
            if callable(value):
                value = value()
            if isinstance(value, (bytes, bytearray)) and value:
                raw = bytes(value)
                break
        if raw is None or hashlib.sha1(raw).hexdigest() != torrent_infohash:
            return None
        files = []
        storage = _value(ti, "files")
        count = int(_value(ti, "num_files"))
        for index in range(count):
            path = storage.file_path(index) \
                if hasattr(storage, "file_path") else storage.file_name(index)
            files.append({"index": index,
                          "size_bytes": int(storage.file_size(index)),
                          "display_name": str(path)[:128]})
        return {
            "manifest_sha256": hashlib.sha256(raw).hexdigest(),
            "total_bytes": int(_value(ti, "total_size")),
            "piece_length": int(_value(ti, "piece_length")),
            "piece_count": int(_value(ti, "num_pieces")),
            "file_count": len(files),
            "files": files,
        }


__all__ = ["LibtorrentEngine", "extract_peers", "ENGINE_NAME"]
