#!/usr/bin/env python3
"""Packet witness + isolation check for the BTSE engine end-to-end run.

Carried from the S2 spike harness (public branch rdte/s2-dht-gha),
unchanged in behaviour: AF_PACKET capture on loopback (outgoing copy
only), parsed for DHT KRPC messages (query type, ro flag, values in
replies) and BitTorrent streams (piece / request bytes, ut_metadata),
plus the isolation check every libtorrent session in this repo is
gated on (loopback only, no default route, external probes refused).
"""
import hashlib, json, os, random, shutil, socket, struct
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

