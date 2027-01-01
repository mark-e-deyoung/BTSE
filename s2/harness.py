#!/usr/bin/env python3
"""BTSE S2 spike harness: can libtorrent fetch BEP9 metadata with
no announce, no DHT store, no payload transfer, no (payload) upload?

MUST run inside the isolated network namespace created by run_isolated.sh.
This file refuses to create any libtorrent session unless its own
isolation check passes first (only lo, no default route, external
connect unreachable). Generated fixture only; no trackers, no bootstrap
nodes, no LSD/UPnP/NAT-PMP, loopback bind only, uTP off, encryption off
(so the packet witness can parse the wire protocol).

Witness: AF_PACKET raw capture on lo (outgoing copy only), parsed for
  - UDP: DHT KRPC messages (query type, ro flag, values/nodes in replies)
  - TCP: BitTorrent streams (message ids, request/piece bytes,
    ut_metadata extension messages)
plus libtorrent session/torrent counters and alerts on every side,
plus /proc/net/dev lo byte counters.
"""
import argparse, hashlib, json, os, random, shutil, socket, struct
import sys, threading, time
from collections import Counter, defaultdict

T0 = time.monotonic()
def now(): return round(time.monotonic() - T0, 3)

# ---------------------------------------------------------------- isolation
def isolation_check():
    r = {}
    r["interfaces_netlink"] = sorted(n for _, n in socket.if_nameindex())
    r["proc_net_route"] = open("/proc/net/route").read().strip().splitlines()
    try:
        r["proc_net_ipv6_route"] = open("/proc/net/ipv6_route").read().strip().splitlines()
    except OSError as e:
        r["proc_net_ipv6_route"] = [f"unreadable: {e}"]
    # default route = destination 00000000 in /proc/net/route
    r["ipv4_default_route_present"] = any(
        len(l.split()) > 1 and l.split()[1] == "00000000"
        for l in r["proc_net_route"][1:])
    # documentation-range addresses; with no route the kernel refuses
    # locally, nothing is transmitted
    probes = {}
    for label, fam, addr in [
        ("tcp_ipv4_192.0.2.1", socket.AF_INET, ("192.0.2.1", 53)),
        ("tcp_ipv6_2001:db8::1", socket.AF_INET6, ("2001:db8::1", 53, 0, 0)),
    ]:
        s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(2)
        try:
            s.connect(addr); probes[label] = "UNEXPECTED_CONNECTED"
        except OSError as e:
            probes[label] = f"errno={e.errno} {os.strerror(e.errno) if e.errno else e}"
        s.close()
    r["external_connect_probes"] = probes
    r["ok"] = (r["interfaces_netlink"] == ["lo"]
               and not r["ipv4_default_route_present"]
               and all("101" in v or "unreachable" in v.lower()
                       for v in probes.values()))
    return r

# ---------------------------------------------------------------- bencode
def bdecode(data, pos=0):
    c = data[pos:pos+1]
    if c == b"i":
        end = data.index(b"e", pos); return int(data[pos+1:end]), end + 1
    if c == b"l":
        pos += 1; out = []
        while data[pos:pos+1] != b"e":
            v, pos = bdecode(data, pos); out.append(v)
        return out, pos + 1
    if c == b"d":
        pos += 1; out = {}
        while data[pos:pos+1] != b"e":
            k, pos = bdecode(data, pos); v, pos = bdecode(data, pos); out[k] = v
        return out, pos + 1
    colon = data.index(b":", pos); n = int(data[pos:colon])
    return data[colon+1:colon+1+n], colon + 1 + n

# ---------------------------------------------------------------- capture
class Capture:
    def __init__(self):
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                  socket.htons(3))
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16*1024*1024)
        self.sock.bind(("lo", 0)); self.sock.settimeout(0.2)
        self.pkts = []; self.stop = False; self.other_ethertype = Counter()
        self.thread = threading.Thread(target=self._run, daemon=True)
    def start(self): self.thread.start()
    def _run(self):
        while not self.stop:
            try: data, addr = self.sock.recvfrom(262144)
            except socket.timeout: continue
            except OSError: break
            if addr[2] != 4:   # PACKET_OUTGOING only; lo gives a 2nd HOST copy
                continue
            if len(data) < 14: continue
            eth = struct.unpack(">H", data[12:14])[0]
            if eth != 0x0800:
                self.other_ethertype[hex(eth)] += 1; continue
            ip = data[14:]
            if len(ip) < 20: continue
            ihl = (ip[0] & 0xF) * 4
            total = struct.unpack(">H", ip[2:4])[0]
            proto = ip[9]
            src = socket.inet_ntoa(ip[12:16]); dst = socket.inet_ntoa(ip[16:20])
            body = ip[ihl:total]
            p = {"t": now(), "proto": proto, "src": src, "dst": dst}
            if proto == 17 and len(body) >= 8:
                p["sport"], p["dport"] = struct.unpack(">HH", body[:4])
                p["payload"] = body[8:]
            elif proto == 6 and len(body) >= 20:
                p["sport"], p["dport"], p["seq"] = struct.unpack(">HHI", body[:8])
                doff = (body[12] >> 4) * 4
                p["tcp_flags"] = body[13]; p["payload"] = body[doff:]
            else:
                p["payload"] = b""
            self.pkts.append(p)
    def finish(self):
        time.sleep(0.3); self.stop = True; self.thread.join(timeout=2)
        stats = None
        try:  # SOL_PACKET=263, PACKET_STATISTICS=6
            rx, drops = struct.unpack("II", self.sock.getsockopt(263, 6, 8))
            stats = {"af_packet_rx": rx, "af_packet_drops": drops}
        except OSError as e:
            stats = {"af_packet_stats_error": str(e)}
        self.sock.close()
        return stats

def phase_of(t, phases):
    cur = "pre"
    for name, start in phases:
        if t >= start: cur = name
    return cur

def summarise_udp(pkts, phases, roles, infohash_bytes):
    counts = Counter(); detail = []
    for p in pkts:
        if p["proto"] != 17: continue
        rec = {"t": p["t"], "phase": phase_of(p["t"], phases),
               "src": f'{p["src"]}:{p["sport"]}', "dst": f'{p["dst"]}:{p["dport"]}',
               "src_role": roles.get(p["sport"], "ephemeral/unknown"),
               "dst_role": roles.get(p["dport"], "ephemeral/unknown"),
               "bytes": len(p["payload"])}
        try:
            msg, _ = bdecode(p["payload"])
            rec["y"] = msg.get(b"y", b"?").decode("utf8", "replace")
            if b"q" in msg: rec["q"] = msg[b"q"].decode("utf8", "replace")
            if msg.get(b"ro") is not None: rec["ro"] = msg[b"ro"]
            a = msg.get(b"a", {}); r = msg.get(b"r", {})
            if isinstance(a, dict):
                if a.get(b"info_hash") is not None:
                    rec["a_info_hash_is_fixture"] = a[b"info_hash"] == infohash_bytes
                for k in (b"port", b"implied_port", b"noseed", b"scrape"):
                    if k in a: rec["a_" + k.decode()] = a[k]
            if isinstance(r, dict):
                rec["r_keys"] = sorted(k.decode("utf8", "replace") for k in r)
                if b"values" in r: rec["r_values_count"] = len(r[b"values"])
                if b"nodes" in r: rec["r_nodes_bytes"] = len(r[b"nodes"])
        except Exception as e:
            rec["parse_error"] = f"{type(e).__name__}: {e}"
            rec["payload_head_hex"] = p["payload"][:32].hex()
        detail.append(rec)
        counts[(rec["phase"], rec["src_role"], rec["dst_role"],
                rec.get("y", "?"), rec.get("q", "-"))] += 1
    return {"counts": [{"phase": k[0], "src_role": k[1], "dst_role": k[2],
                        "y": k[3], "q": k[4], "n": v}
                       for k, v in sorted(counts.items())],
            "messages": detail}

MSG_NAMES = {0:"choke",1:"unchoke",2:"interested",3:"not_interested",
             4:"have",5:"bitfield",6:"request",7:"piece",8:"cancel",
             9:"port",13:"suggest",14:"have_all",15:"have_none",
             16:"reject",17:"allowed_fast",20:"extended",21:"hash_request",
             22:"hashes",23:"hash_reject"}

def parse_bt_stream(data):
    out = {"stream_bytes": len(data)}
    if not data.startswith(b"\x13BitTorrent protocol"):
        out["parse"] = "no plaintext BT handshake at stream start"
        out["head_hex"] = data[:32].hex(); return out
    out["handshake_infohash"] = data[28:48].hex()
    pos = 68; counts = Counter(); piece_data = 0; request_bytes = 0
    ext = []; keepalives = 0; errors = []
    while pos + 4 <= len(data):
        (n,) = struct.unpack(">I", data[pos:pos+4]); pos += 4
        if n == 0: keepalives += 1; continue
        if pos + n > len(data):
            errors.append(f"truncated message len={n} at {pos}, stream {len(data)}")
            break
        mid = data[pos]; body = data[pos+1:pos+n]; pos += n
        counts[MSG_NAMES.get(mid, f"id{mid}")] += 1
        if mid == 7: piece_data += max(0, len(body) - 8)
        if mid == 6 and len(body) >= 12:
            request_bytes += struct.unpack(">I", body[8:12])[0]
        if mid == 20 and body:
            e = {"ext_id": body[0], "len": len(body)}
            try:
                d, end = bdecode(body, 1)
                if isinstance(d, dict):
                    for k in (b"msg_type", b"piece", b"total_size", b"metadata_size"):
                        if k in d: e[k.decode()] = d[k]
                    if b"m" in d and isinstance(d[b"m"], dict):
                        e["m"] = {k.decode("utf8","replace"): v for k, v in d[b"m"].items()}
                    if b"v" in d: e["v"] = d[b"v"].decode("utf8", "replace")
                    e["trailing_bytes_after_bencode"] = len(body) - end
            except Exception as ex:
                e["bencode_error"] = str(ex)
            ext.append(e)
    out.update({"parse": "ok", "message_counts": dict(counts),
                "piece_payload_bytes": piece_data,
                "requested_payload_bytes": request_bytes,
                "keepalives": keepalives, "extended_messages": ext,
                "unparsed_tail_bytes": len(data) - pos, "errors": errors})
    return out

def summarise_tcp(pkts, phases, roles):
    flows = defaultdict(list)
    for p in pkts:
        if p["proto"] == 6:
            flows[(p["sport"], p["dport"])].append(p)
    out = []
    for (sp, dp), ps in sorted(flows.items()):
        segs = {}
        for p in ps:
            if p["payload"]:
                segs.setdefault(p["seq"], p["payload"])
        data = b""; gaps = 0
        if segs:
            base = min(segs)
            size = max(seq - base + len(b) for seq, b in segs.items())
            buf = bytearray(size); filled = bytearray(size)
            for seq, b in segs.items():
                off = seq - base
                buf[off:off+len(b)] = b
                filled[off:off+len(b)] = b"\x01" * len(b)
            gaps = filled.count(0); data = bytes(buf)
        out.append({"sport": sp, "dport": dp,
                    "src_role": roles.get(sp, "ephemeral"),
                    "dst_role": roles.get(dp, "ephemeral"),
                    "packets": len(ps), "first_t": ps[0]["t"], "last_t": ps[-1]["t"],
                    "phases": sorted({phase_of(p["t"], phases) for p in ps}),
                    "reassembly_gap_bytes": gaps,
                    "bt": parse_bt_stream(data) if data else {"stream_bytes": 0}})
    return out

def lo_counters():
    for line in open("/proc/net/dev"):
        if line.strip().startswith("lo:"):
            f = line.split(":")[1].split()
            return {"rx_bytes": int(f[0]), "rx_packets": int(f[1]),
                    "tx_bytes": int(f[8]), "tx_packets": int(f[9])}
    return {}

# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", required=True,
                    choices=["direct", "incoming", "dht-candidate", "dht-control"])
    ap.add_argument("--name", required=True)
    ap.add_argument("--probe-flags", default="",
                    help="comma list of lt.torrent_flags names for the probe torrent")
    ap.add_argument("--linger", type=float, default=10.0)
    ap.add_argument("--probe-no-incoming", action="store_true",
                    help="probe session enable_incoming_tcp=False")
    ap.add_argument("--probe-read-only", choices=["on", "off"], default="on",
                    help="dht-candidate only: probe session dht_read_only "
                         "(off cells are diagnostic A/B only, NOT the "
                         "protected configuration)")
    ap.add_argument("--get-peers-window", type=float, default=12.0,
                    help="dht-candidate only: seconds to wait per "
                         "dht_get_peers attempt for the reply alert")
    ap.add_argument("--out", required=True)
    ap.add_argument("--workdir", required=True)
    args = ap.parse_args()

    iso = isolation_check()
    if not iso["ok"]:
        print(json.dumps({"REFUSED_isolation_check_failed": iso}, indent=2))
        return 3

    import libtorrent as lt   # session creation only after isolation proof
    result = {"name": args.name, "scenario": args.scenario,
              "libtorrent_version": lt.version,
              "python_version": sys.version.split()[0],
              "isolation": iso, "phases": [], "events": [], "notes": []}
    phases = result["phases"]
    def phase(name):
        phases.append((name, now())); print(f'[{now():7.2f}] phase {name}', flush=True)
    def event(**kw):
        kw["t"] = now(); result["events"].append(kw); print("  event", kw, flush=True)

    # ---- generated fixture (deterministic, generated-only) ----
    work = args.workdir
    if os.path.exists(work): shutil.rmtree(work)
    seed_dir = os.path.join(work, "seeder"); probe_dir = os.path.join(work, "probe")
    os.makedirs(os.path.join(seed_dir, "fixture")); os.makedirs(probe_dir)
    payload = random.Random(20261217).randbytes(16 * 1024 * 1024)
    with open(os.path.join(seed_dir, "fixture", "payload.bin"), "wb") as f:
        f.write(payload)
    fs = lt.file_storage()
    lt.add_files(fs, os.path.join(seed_dir, "fixture"))
    ct = lt.create_torrent(fs, 16384, lt.create_torrent.v1_only)
    lt.set_piece_hashes(ct, seed_dir)
    ti = lt.torrent_info(lt.bencode(ct.generate()))
    infohash = str(ti.info_hash())
    infohash_bytes = bytes.fromhex(infohash)
    result["fixture"] = {"infohash_generated": infohash,
                         "total_size": ti.total_size(),
                         "piece_length": ti.piece_length(),
                         "num_pieces": ti.num_pieces(),
                         "num_files": ti.num_files(),
                         "metadata_size": ti.metadata_size(),
                         "trackers": [t.url for t in ti.trackers()],
                         "payload_sha256": hashlib.sha256(payload).hexdigest()}
    del payload

    PORTS = {"seeder": 41001, "witness": 41002, "probe": 41003, "querier": 41004}
    roles = {v: k for k, v in PORTS.items()}
    result["ports"] = PORTS
    defaults = lt.default_settings()
    def make_session(role, dht=False, dht_read_only=False, dht_announce_interval=900, incoming_tcp=True):
        s = {
            "listen_interfaces": f"127.0.0.1:{PORTS[role]}",
            "listen_system_port_fallback": False,
            "enable_dht": dht, "enable_lsd": False,
            "enable_upnp": False, "enable_natpmp": False,
            "dht_bootstrap_nodes": "",
            "dht_read_only": dht_read_only,
            "dht_announce_interval": dht_announce_interval,
            "dht_restrict_routing_ips": False,
            "dht_restrict_search_ips": False,
            "dht_ignore_dark_internet": False,
            "dht_extended_routing_table": False,
            "dht_enforce_node_id": False,
            "dht_privacy_lookups": False,
            "enable_incoming_utp": False, "enable_outgoing_utp": False,
            "enable_incoming_tcp": incoming_tcp, "enable_outgoing_tcp": True,
            "enable_ip_notifier": False,
            "in_enc_policy": int(lt.enc_policy.pe_disabled),
            "out_enc_policy": int(lt.enc_policy.pe_disabled),
            "allowed_enc_level": int(lt.enc_level.pe_plaintext),
            "announce_crypto_support": False,
            "allow_multiple_connections_per_ip": True,
            "alert_mask": int(lt.alert.category_t.error_notification
                              | lt.alert.category_t.peer_notification
                              | lt.alert.category_t.status_notification
                              | lt.alert.category_t.tracker_notification
                              | lt.alert.category_t.dht_notification
                              | lt.alert.category_t.dht_operation_notification
                              | lt.alert.category_t.connect_notification
                              | lt.alert.category_t.port_mapping_notification),
            "alert_queue_size": 10000,
            "connections_limit": 50,
            "peer_connect_timeout": 5,
            "user_agent": "btse-s2-spike",
        }
        unknown = [k for k in s if k not in defaults]
        assert not unknown, f"unknown settings keys: {unknown}"
        result.setdefault("session_settings", {})[role] = s
        return lt.session(s)

    sessions = {}; alert_counts = Counter(); interesting = []
    def pump():
        for role, ses in sessions.items():
            for a in ses.pop_alerts():
                what = a.what(); alert_counts[f"{role}:{what}"] += 1
                if what in ("dht_get_peers_reply", "dht_announce", "dht_get_peers",
                            "dht_outgoing_get_peers", "metadata_received",
                            "metadata_failed", "dht_bootstrap", "listen_failed",
                            "torrent_error", "file_error", "portmap_error",
                            "lsd_error", "tracker_error", "dht_pkt",
                            "external_ip", "torrent_finished", "peer_ban"):
                    rec = {"t": now(), "role": role, "what": what,
                           "message": a.message()[:300]}
                    for attr in ("num_peers", "port", "ip"):
                        if hasattr(a, attr):
                            try:
                                v = getattr(a, attr)
                                rec[attr] = str(v() if callable(v) else v)
                            except Exception: pass
                    if hasattr(a, "peers"):
                        # libtorrent 2.0 python bindings: peers is a METHOD
                        # (peers()), not a property. Run 3's artifact proved
                        # the alert fired 6x while iterating the bound method
                        # raised "'method' object is not iterable" and the
                        # peers were silently dropped (peers_error only).
                        try:
                            pv = a.peers
                            pv = pv() if callable(pv) else pv
                            rec["peers"] = [str(x) for x in pv]
                        except Exception as e: rec["peers_error"] = str(e)
                    if hasattr(a, "info_hash"):
                        try: rec["info_hash"] = str(a.info_hash)
                        except Exception: pass
                    interesting.append(rec)
    def wait_until(cond, timeout, label):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            pump()
            if cond(): event(wait=label, outcome="met"); return True
            time.sleep(0.1)
        pump(); event(wait=label, outcome=f"timeout_after_{timeout}s"); return False
    def sleep_pump(sec):
        end = time.monotonic() + sec
        while time.monotonic() < end:
            pump(); time.sleep(0.1)
        pump()

    def flag_value(names):
        v = 0
        for n in names: v |= int(getattr(lt.torrent_flags, n))
        return v
    def decode_flags(v):
        return [n for n in dir(lt.torrent_flags)
                if not n.startswith("_") and n != "default_flags"
                and v & int(getattr(lt.torrent_flags, n))]

    def torrent_snapshot(h):
        if h is None: return None
        s = h.status()
        keys = ["state", "has_metadata", "is_seeding", "is_finished", "paused",
                "upload_mode", "stop_when_ready", "announcing_to_dht",
                "announcing_to_lsd", "announcing_to_trackers",
                "total_download", "total_upload", "total_payload_download",
                "total_payload_upload", "total_failed_bytes", "total_done",
                "total_wanted", "num_peers", "num_connections", "list_peers",
                "list_seeds", "progress", "error"]
        out = {}
        for k in keys:
            try:
                v = getattr(s, k)
                out[k] = str(v) if k in ("state", "error") else v
            except Exception as e: out[k] = f"ERR {e}"
        try: out["flags_int"] = int(s.flags); out["flags"] = decode_flags(int(s.flags))
        except Exception as e: out["flags_error"] = str(e)
        try: out["file_priorities"] = [int(x) for x in h.get_file_priorities()]
        except Exception as e: out["file_priorities_error"] = str(e)
        return out
    def session_snapshot(ses):
        s = ses.status()
        return {k: getattr(s, k) for k in
                ["total_download", "total_upload", "total_payload_download",
                 "total_payload_upload", "total_dht_download", "total_dht_upload",
                 "total_tracker_download", "total_tracker_upload",
                 "total_failed_bytes", "total_redundant_bytes", "dht_nodes",
                 "dht_torrents", "dht_node_cache", "num_peers",
                 "has_incoming_connections"]}

    cap = Capture(); cap.start()
    result["lo_counters_start"] = lo_counters()
    handles = {}
    probe_flag_names = [x for x in args.probe_flags.split(",") if x]
    result["probe_flag_names_requested"] = probe_flag_names

    def add_seeder_torrent(dht_enabled):
        atp = lt.add_torrent_params()
        atp.ti = ti; atp.save_path = seed_dir
        names = ["disable_lsd", "disable_pex"] + ([] if dht_enabled else ["disable_dht"])
        atp.flags = (int(lt.torrent_flags.default_flags) & ~int(lt.torrent_flags.paused)
                     | flag_value(names))
        result["seeder_torrent_flags"] = decode_flags(int(atp.flags))
        h = sessions["seeder"].add_torrent(atp); handles["seeder"] = h
        return h
    def add_probe_torrent():
        atp = lt.add_torrent_params()
        atp.info_hashes = lt.info_hash_t(lt.sha1_hash(infohash_bytes))
        atp.save_path = probe_dir
        atp.flags = (int(lt.torrent_flags.default_flags) & ~int(lt.torrent_flags.paused)
                     | flag_value(probe_flag_names))
        result["probe_torrent_flags_at_add"] = decode_flags(int(atp.flags))
        result["probe_torrent_flags_int_at_add"] = int(atp.flags)
        h = sessions["probe"].add_torrent(atp); handles["probe"] = h
        return h
    def udp_queries(src_role=None, q=None):
        n = 0
        for p in cap.pkts:
            if p["proto"] != 17: continue
            if src_role and roles.get(p["sport"]) != src_role: continue
            try:
                m, _ = bdecode(p["payload"])
            except Exception: continue
            if q and m.get(b"q") != q: continue
            n += 1
        return n
    def metadata_result(h):
        out = {"has_metadata": h.status().has_metadata}
        if out["has_metadata"]:
            pti = h.torrent_file()
            raw = None
            for meth in ("metadata", "info_section"):
                try:
                    v = getattr(pti, meth)
                    v = v() if callable(v) else v
                    if isinstance(v, (bytes, bytearray)) and v:
                        raw = bytes(v); out["raw_info_source"] = meth; break
                    out[f"{meth}_type"] = str(type(v))
                except Exception as e:
                    out[f"{meth}_error"] = str(e)
            if raw is not None:
                out["raw_info_len"] = len(raw)
                out["raw_info_sha1"] = hashlib.sha1(raw).hexdigest()
                out["raw_info_sha1_matches_infohash"] = \
                    hashlib.sha1(raw).hexdigest() == infohash
                out["raw_info_sha256"] = hashlib.sha256(raw).hexdigest()
            out.update({"ti_info_hash": str(pti.info_hash()),
                        "total_size": pti.total_size(),
                        "num_pieces": pti.num_pieces(),
                        "num_files": pti.num_files(),
                        "metadata_size": pti.metadata_size()})
        return out

    try:
        if args.scenario == "direct":
            phase("seeder_setup")
            sessions["seeder"] = make_session("seeder", dht=False)
            sh = add_seeder_torrent(dht_enabled=False)
            wait_until(lambda: sh.status().is_seeding, 30, "seeder_seeding")
            phase("probe")
            sessions["probe"] = make_session("probe", dht=False, incoming_tcp=not args.probe_no_incoming)
            ph = add_probe_torrent()
            ph.connect_peer(("127.0.0.1", PORTS["seeder"]))
            got = wait_until(lambda: ph.status().has_metadata, 25, "probe_metadata")
            result["metadata_at_first_observation"] = metadata_result(ph)
            if "control" in args.name:
                wait_until(lambda: ph.status().is_finished, 60, "control_download_finished")
            phase("linger")
            sleep_pump(args.linger)

        elif args.scenario == "incoming":
            # After the probe has metadata, a third party connects TO the
            # probe and tries to download: does the probe serve metadata
            # and/or any payload? (the "no upload" question, inbound side)
            phase("seeder_setup")
            sessions["seeder"] = make_session("seeder", dht=False)
            sh = add_seeder_torrent(dht_enabled=False)
            wait_until(lambda: sh.status().is_seeding, 30, "seeder_seeding")
            phase("probe")
            sessions["probe"] = make_session("probe", dht=False, incoming_tcp=not args.probe_no_incoming)
            ph = add_probe_torrent()
            ph.connect_peer(("127.0.0.1", PORTS["seeder"]))
            wait_until(lambda: ph.status().has_metadata, 25, "probe_metadata")
            result["metadata_at_first_observation"] = metadata_result(ph)
            phase("third_party_connects_to_probe")
            sessions["querier"] = make_session("querier", dht=False)
            atp = lt.add_torrent_params()
            atp.info_hashes = lt.info_hash_t(lt.sha1_hash(infohash_bytes))
            qdir = os.path.join(work, "querier"); os.makedirs(qdir)
            atp.save_path = qdir
            atp.flags = (int(lt.torrent_flags.default_flags)
                         & ~int(lt.torrent_flags.paused)
                         | flag_value(["disable_dht", "disable_lsd", "disable_pex"]))
            qh = sessions["querier"].add_torrent(atp); handles["querier"] = qh
            qh.connect_peer(("127.0.0.1", PORTS["probe"]))
            wait_until(lambda: qh.status().has_metadata, 20,
                       "third_party_metadata_from_probe")
            result["third_party_has_metadata"] = qh.status().has_metadata
            phase("linger")
            sleep_pump(args.linger)

        else:  # DHT scenarios
            candidate = args.scenario == "dht-candidate"
            phase("bootstrap")
            sessions["seeder"] = make_session("seeder", dht=True, dht_announce_interval=10)
            sessions["witness"] = make_session("witness", dht=True, dht_announce_interval=10)
            sessions["probe"] = make_session(
                "probe", dht=True,
                dht_read_only=(candidate and args.probe_read_only == "on"),
                dht_announce_interval=10)
            if candidate:
                result["cell"] = {
                    "dht_read_only": args.probe_read_only == "on",
                    "get_peers_window_s": args.get_peers_window,
                    "diagnostic_only": args.probe_read_only == "off",
                }
            for a in sessions:
                for b in sessions:
                    if a != b:
                        sessions[a].add_dht_node(("127.0.0.1", PORTS[b]))
            sleep_pump(6)
            event(dht_nodes_after_bootstrap={
                r: sessions[r].status().dht_nodes for r in sessions})
            phase("seeder_announce")
            sh = add_seeder_torrent(dht_enabled=True)
            wait_until(lambda: sh.status().is_seeding, 30, "seeder_seeding")
            auto = wait_until(
                lambda: udp_queries("seeder", b"announce_peer") > 0, 25,
                "seeder_auto_announce_peer_packet")
            result["seeder_auto_announce_observed"] = auto
            if not auto:
                event(seeder_explicit_dht_announce="auto announce not seen in 25s; "
                      "seeder (setup side only) announces explicitly")
                sessions["seeder"].dht_announce(lt.sha1_hash(infohash_bytes),
                                                PORTS["seeder"], 0)
                sleep_pump(6)
            else:
                sleep_pump(3)

            if candidate:
                phase("probe_get_peers")
                peers_seen = []
                for attempt in range(1, 4):
                    sessions["probe"].dht_get_peers(lt.sha1_hash(infohash_bytes))
                    event(probe_dht_get_peers_attempt=attempt)
                    def have_reply():
                        return any(a["what"] == "dht_get_peers_reply"
                                   and a["role"] == "probe" and a.get("peers")
                                   for a in interesting)
                    if wait_until(have_reply, args.get_peers_window,
                                  f"get_peers_reply_attempt_{attempt}"):
                        break
                for a in interesting:
                    if a["what"] == "dht_get_peers_reply" and a["role"] == "probe":
                        peers_seen += a.get("peers", [])
                result["probe_dht_peers_seen"] = sorted(set(peers_seen))
                phase("probe_metadata")
                ph = add_probe_torrent()
                target = None; source = "manual_fallback_no_dht_peers"
                for pstr in result["probe_dht_peers_seen"]:
                    # alert peer strings look like "127.0.0.1:41001"
                    try:
                        ip, port = pstr.rsplit(":", 1); port = int(port)
                    except ValueError:
                        continue
                    if port != PORTS["probe"]:
                        target = (ip.strip("() "), port); source = "dht_get_peers_reply"
                        break
                if target is None:
                    target = ("127.0.0.1", PORTS["seeder"])
                result["connect_target"] = str(target)
                result["connect_target_source"] = source
                ph.connect_peer(target)
                wait_until(lambda: ph.status().has_metadata, 25, "probe_metadata")
                result["metadata_at_first_observation"] = metadata_result(ph)
                phase("linger")
                sleep_pump(args.linger)
                phase("store_check")
                # Fresh querier bootstrapped only to the probe: if the probe
                # stored peers for the fixture and serves them, a reply with
                # `values` will come from the probe's port in this phase.
                sessions["querier"] = make_session("querier", dht=True,
                                                   dht_announce_interval=10)
                sessions["querier"].add_dht_node(("127.0.0.1", PORTS["probe"]))
                sleep_pump(4)
                sessions["querier"].dht_get_peers(lt.sha1_hash(infohash_bytes))
                sleep_pump(12)
                result["probe_announce_peer_wire"] = udp_queries("probe", b"announce_peer")
                result["probe_get_peers_wire"] = udp_queries("probe", b"get_peers")
            else:  # dht-control: unprotected probe torrent, DHT enabled
                phase("probe_unprotected")
                ph = add_probe_torrent()
                wait_until(lambda: ph.status().has_metadata, 30,
                           "control_auto_discovery_metadata")
                if not ph.status().has_metadata:
                    event(control_manual_connect="no auto discovery in 30s; "
                          "connect_peer to seeder so payload/announce controls still run")
                    ph.connect_peer(("127.0.0.1", PORTS["seeder"]))
                    wait_until(lambda: ph.status().has_metadata, 25, "control_metadata")
                result["metadata_at_first_observation"] = metadata_result(ph)
                wait_until(lambda: ph.status().is_finished, 60, "control_download_finished")
                phase("linger")
                sleep_pump(args.linger)
    finally:
        pump()
        result["torrents_final"] = {r: torrent_snapshot(h) for r, h in handles.items()}
        result["sessions_final"] = {r: session_snapshot(s) for r, s in sessions.items()}
        if "probe" in handles:
            result["metadata_final"] = metadata_result(handles["probe"])
        result["probe_save_dir_listing"] = []
        for root, dirs, files in os.walk(probe_dir):
            for f in files:
                fp = os.path.join(root, f)
                result["probe_save_dir_listing"].append(
                    {"path": os.path.relpath(fp, probe_dir),
                     "bytes": os.path.getsize(fp)})
        result["alert_counts"] = dict(sorted(alert_counts.items()))
        result["alerts_interesting"] = interesting
        result["lo_counters_end"] = lo_counters()
        result["capture_stats"] = cap.finish()
        result["capture_other_ethertype"] = dict(cap.other_ethertype)
        result["capture_packet_count"] = len(cap.pkts)
        result["non_loopback_packets"] = [
            {"t": p["t"], "proto": p["proto"], "src": p["src"], "dst": p["dst"]}
            for p in cap.pkts if not (p["src"].startswith("127.")
                                     and p["dst"].startswith("127."))]
        result["udp_dht"] = summarise_udp(cap.pkts, phases, roles, infohash_bytes)
        result["tcp_flows"] = summarise_tcp(cap.pkts, phases, roles)
        result["phases"] = [{"name": n, "t": t} for n, t in phases]
        # drop sessions before exit
        sessions.clear(); handles.clear()
        with open(args.out, "w") as f:
            json.dump(result, f, indent=2, default=str)
        shutil.rmtree(work, ignore_errors=True)
    print(f"wrote {args.out}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
