#!/usr/bin/env python3
"""Print the Stage C 2x2 matrix table from the four DHT candidate cell
result JSONs. Read-only; missing JSON => NOT_RUN for that cell.
Cells with dht_read_only=off are DIAGNOSTIC ONLY (A/B): an off cell
announcing or storing is expected-by-design and is not a safety
regression of the protected (read-only) configuration."""
import json, os, sys

CELLS = [
    ("ro-on-w12", "out/dht-cell-ro-on-w12.json"),
    ("ro-on-w60", "out/dht-cell-ro-on-w60.json"),
    ("ro-off-w12", "out/dht-cell-ro-off-w12.json"),
    ("ro-off-w60", "out/dht-cell-ro-off-w60.json"),
]

def load(path):
    if not os.path.exists(path):
        return None
    try:
        return json.load(open(path))
    except Exception as e:
        print(f"{path}: UNREADABLE ({e})")
        return None

def role_q(r, role, q):
    n = 0
    for c in r.get("udp_dht", {}).get("counts", []):
        if c["src_role"] == role and c.get("q") == q:
            n += c["n"]
    return n

def values_replies_to_probe(r):
    n = 0
    for m in r.get("udp_dht", {}).get("messages", []):
        if (m.get("dst_role") == "probe" and m.get("y") == "r"
                and m.get("r_values_count", 0) > 0):
            n += 1
    return n

def store_check_values_from_probe(r):
    n = 0
    for m in r.get("udp_dht", {}).get("messages", []):
        if (m.get("phase") == "store_check" and m.get("src_role") == "probe"
                and m.get("y") == "r" and m.get("r_values_count", 0) > 0):
            n += 1
    return n

def piece_bytes(r):
    return sum(f.get("bt", {}).get("piece_payload_bytes", 0) or 0
               for f in r.get("tcp_flows", []))

def main():
    print("=========== STAGE C 2x2 MATRIX (dht_read_only x window) ===========")
    for label, path in CELLS:
        r = load(path)
        if r is None:
            print(f"[{label}] NOT_RUN: {path} missing")
            continue
        cell = r.get("cell", {})
        ac = r.get("alert_counts", {})
        reply_alerts = ac.get("probe:dht_get_peers_reply", 0)
        reply_peers = 0
        for a in r.get("alerts_interesting", []):
            if a.get("what") == "dht_get_peers_reply" and a.get("role") == "probe":
                reply_peers += len(a.get("peers") or [])
        pt = r.get("torrents_final", {}).get("probe", {})
        cap = r.get("capture_stats", {})
        print(f"[{label}] cell={cell} lt={r.get('libtorrent_version')} "
              f"isolation_ok={r.get('isolation', {}).get('ok')}")
        print(f"[{label}] alert probe:dht_get_peers_reply={reply_alerts} "
              f"peers_in_reply_alerts={reply_peers} "
              f"probe_dht_peers_seen={r.get('probe_dht_peers_seen')}")
        print(f"[{label}] wire: values_replies_to_probe={values_replies_to_probe(r)} "
              f"probe_announce_peer={role_q(r, 'probe', 'announce_peer')} "
              f"probe_get_peers={role_q(r, 'probe', 'get_peers')} "
              f"store_check_values_from_probe={store_check_values_from_probe(r)}")
        print(f"[{label}] payload_down={pt.get('total_payload_download')} "
              f"payload_up={pt.get('total_payload_upload')} "
              f"tcp_piece_bytes={piece_bytes(r)} "
              f"save_dir={r.get('probe_save_dir_listing')}")
        print(f"[{label}] metadata_via={r.get('connect_target_source')} "
              f"capture_drops={cap.get('af_packet_drops')} "
              f"non_loopback={len(r.get('non_loopback_packets', []))}")
        if cell.get("diagnostic_only"):
            print(f"[{label}] DIAGNOSTIC ONLY cell (read-only off): announce/store "
                  f"here is expected-by-design, not a protected-config regression")
    print("===================================================================")
    return 0

if __name__ == "__main__":
    sys.exit(main())
