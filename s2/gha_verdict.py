#!/usr/bin/env python3
"""Print an evidence-tier verdict block from S2 harness result JSONs
produced by the GHA venue run. Missing/refused JSON => NOT_RUN, stated
plainly. This script only reads the JSON files; it runs no sessions."""
import json, os, sys

def load(name):
    if not os.path.exists(name):
        return None
    try:
        return json.load(open(name))
    except Exception as e:
        print(f"{name}: UNREADABLE ({e})")
        return None

def udp_counts(r):
    out = {}
    for c in r.get("udp_dht", {}).get("counts", []):
        key = (c["phase"], c["src_role"], c["q"])
        out[key] = out.get(key, 0) + c["n"]
    return out

def role_q(r, role, q):
    return sum(n for (ph, sr, qq), n in udp_counts(r).items()
               if sr == role and qq == q)

def piece_bytes(r):
    return sum(f.get("bt", {}).get("piece_payload_bytes", 0) or 0
               for f in r.get("tcp_flows", []))

def requested_bytes(r):
    return sum(f.get("bt", {}).get("requested_payload_bytes", 0) or 0
               for f in r.get("tcp_flows", []))

def store_check_values_from_probe(r):
    n = 0
    for m in r.get("udp_dht", {}).get("messages", []):
        if (m.get("phase") == "store_check" and m.get("src_role") == "probe"
                and m.get("y") == "r" and m.get("r_values_count", 0) > 0):
            n += 1
    return n

def probe_replies_with_values(r):
    n = 0
    for m in r.get("udp_dht", {}).get("messages", []):
        if m.get("y") == "r" and m.get("r_values_count", 0) > 0:
            n += 1
    return n

def common(r, label):
    iso = r.get("isolation", {})
    cap = r.get("capture_stats", {})
    pt = r.get("torrents_final", {}).get("probe", {})
    print(f"[{label}] libtorrent={r.get('libtorrent_version')} "
          f"isolation_ok={iso.get('ok')} ifaces={iso.get('interfaces_netlink')}")
    print(f"[{label}] capture_packets={r.get('capture_packet_count')} "
          f"drops={cap.get('af_packet_drops')} "
          f"non_loopback={len(r.get('non_loopback_packets', []))}")
    print(f"[{label}] probe torrent: payload_down={pt.get('total_payload_download')} "
          f"payload_up={pt.get('total_payload_upload')} "
          f"tcp_piece_bytes={piece_bytes(r)} tcp_requested_bytes={requested_bytes(r)} "
          f"probe_save_dir={r.get('probe_save_dir_listing')}")
    md = r.get("metadata_final") or {}
    print(f"[{label}] metadata: has={md.get('has_metadata')} "
          f"sha1_matches={md.get('raw_info_sha1_matches_infohash')} "
          f"raw_len={md.get('raw_info_len')}")

def main():
    print("================ S2 GHA VENUE VERDICT ================")
    d = load("out/dht-candidate-gha.json")
    c = load("out/dht-control-gha.json")
    b = load("out/direct-candidate-gha.json")

    print("--- BEP9 direct control (protected, known-good locally) ---")
    if b is None:
        print("NOT_RUN: direct-candidate JSON missing (isolation refusal or crash)")
    else:
        common(b, "direct")
        ok = (piece_bytes(b) == 0
              and (b.get("torrents_final", {}).get("probe", {})
                   .get("total_payload_download") == 0)
              and (b.get("metadata_final") or {}).get("raw_info_sha1_matches_infohash"))
        print(f"[direct] BEP9 protected control reproduced: {bool(ok)}")

    print("--- DHT candidate (protected probe, read-only DHT) ---")
    if d is None:
        print("NOT_RUN: dht-candidate JSON missing (isolation refusal or crash)")
    else:
        common(d, "dht-candidate")
        total_udp = sum(udp_counts(d).values())
        print(f"[dht-candidate] udp_messages_total={total_udp}")
        print(f"[dht-candidate] probe get_peers queries={role_q(d, 'probe', 'get_peers')} "
              f"probe announce_peer queries={role_q(d, 'probe', 'announce_peer')}")
        print(f"[dht-candidate] seeder announce_peer queries={role_q(d, 'seeder', 'announce_peer')} "
              f"seeder_auto_announce_observed={d.get('seeder_auto_announce_observed')}")
        print(f"[dht-candidate] probe_dht_peers_seen={d.get('probe_dht_peers_seen')}")
        print(f"[dht-candidate] connect_target_source={d.get('connect_target_source')} "
              f"target={d.get('connect_target')}")
        print(f"[dht-candidate] udp replies carrying values (any)={probe_replies_with_values(d)}")
        print(f"[dht-candidate] store_check: replies FROM probe with values="
              f"{store_check_values_from_probe(d)} "
              f"(>0 would mean the probe stored and serves peers)")
        ro = [m.get("ro") for m in d.get("udp_dht", {}).get("messages", [])
              if m.get("src_role") == "probe" and m.get("y") == "q"]
        print(f"[dht-candidate] probe query ro flags seen={ro}")

    print("--- DHT control (unprotected probe; witness must catch announce) ---")
    if c is None:
        print("NOT_RUN: dht-control JSON missing (isolation refusal or crash)")
    else:
        common(c, "dht-control")
        total_udp = sum(udp_counts(c).values())
        print(f"[dht-control] udp_messages_total={total_udp}")
        print(f"[dht-control] seeder announce_peer={role_q(c, 'seeder', 'announce_peer')} "
              f"probe announce_peer={role_q(c, 'probe', 'announce_peer')} "
              f"seeder_auto_announce_observed={c.get('seeder_auto_announce_observed')}")
    print("=======================================================")
    return 0

if __name__ == "__main__":
    sys.exit(main())
