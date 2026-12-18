#!/usr/bin/env python3
"""BTSE engine end-to-end driver (RDTE, synthetic, loopback-only).

Runs INSIDE the isolated namespace created by run_isolated.sh and
refuses to create any libtorrent session unless the isolation check
passes first.  Inside one namespace it runs the whole stack for real:

  seeder + witness   two libtorrent DHT nodes; the seeder serves the
                     generated deterministic 16 MiB fixture and
                     announces it to the local DHT;
  access server      `python3 -m btse_access serve --engine libtorrent`
                     as a subprocess, Unix socket only, real adapter;
  reference client   capabilities -> admit (operator-bound synthetic
                     descriptor) -> operator run_next -> read, plus a
                     negative admission of an unregistered infohash;
  packet witness     AF_PACKET capture parsed for DHT and BitTorrent
                     traffic (see witness.py).

Assertions are made from BOTH sides: the API-visible observation
record (evidence level, manifest SHA-256, peer counts) and the packet
witness (probe announce_peer = 0, values served by probe = 0, payload
piece/request bytes on probe flows = 0, isolation clean).  The
result JSON is written to --out; exit 0 iff every assertion passes.
Generated fixture only; no trackers, no public DHT bootstrap, no
external contact; there is no host-network fallback.
"""

import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for _sub in ("s1access", "s1", "s0"):
    sys.path.insert(0, str(ROOT / _sub))
sys.path.insert(0, str(HERE))

import witness  # noqa: E402

PORTS = {"seeder": 41001, "witness": 41002, "probe": 41003, "querier": 41004}
ROLES = {v: k for k, v in PORTS.items()}
FIXTURE_BYTES = 16 * 1024 * 1024


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--workdir", required=True)
    args = ap.parse_args()

    result = {"assertions": {}, "details": {}}
    A = result["assertions"]

    def check(name, ok, detail=None):
        A[name] = bool(ok)
        if detail is not None:
            result["details"][name] = detail
        print(f"assert {name}: {'PASS' if ok else 'FAIL'} {detail or ''}",
              flush=True)

    iso = witness.isolation_check()
    result["isolation"] = iso
    if not iso["ok"]:
        check("isolation_check", False, "refusing to run outside the "
                                        "isolated namespace")
        Path(args.out).write_text(json.dumps(result, indent=2, default=str))
        return 3
    check("isolation_check", True)

    import libtorrent as lt
    result["libtorrent_version"] = lt.version

    work = Path(args.workdir)
    if work.exists():
        shutil.rmtree(work)
    (work / "seeder" / "fixture").mkdir(parents=True)
    (work / "probe-save").mkdir(parents=True)

    # ---- generated fixture (deterministic, generated-only) --------------
    payload = random.Random(20261217).randbytes(FIXTURE_BYTES)
    (work / "seeder" / "fixture" / "payload.bin").write_bytes(payload)
    result["details"]["payload_sha256"] = hashlib.sha256(payload).hexdigest()
    del payload
    fs = lt.file_storage()
    lt.add_files(fs, str(work / "seeder" / "fixture"))
    ct = lt.create_torrent(fs, 16384, lt.create_torrent.v1_only)
    lt.set_piece_hashes(ct, str(work / "seeder"))
    ti = lt.torrent_info(lt.bencode(ct.generate()))
    infohash = str(ti.info_hash())
    infohash_bytes = bytes.fromhex(infohash)
    result["details"]["fixture_infohash"] = infohash

    defaults = lt.default_settings()

    def make_session(role, dht=True):
        s = {
            "listen_interfaces": f"127.0.0.1:{PORTS[role]}",
            "listen_system_port_fallback": False,
            "enable_dht": dht, "enable_lsd": False,
            "enable_upnp": False, "enable_natpmp": False,
            "dht_bootstrap_nodes": "", "dht_read_only": False,
            "dht_announce_interval": 10,
            "dht_restrict_routing_ips": False,
            "dht_restrict_search_ips": False,
            "dht_ignore_dark_internet": False,
            "dht_extended_routing_table": False,
            "dht_enforce_node_id": False,
            "dht_privacy_lookups": False,
            "enable_incoming_utp": False, "enable_outgoing_utp": False,
            "enable_incoming_tcp": True, "enable_outgoing_tcp": True,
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
            "user_agent": "btse-e2e-setup",
        }
        unknown = [k for k in s if k not in defaults]
        assert not unknown, f"unknown settings keys: {unknown}"
        return lt.session(s)

    def pump(sessions):
        for ses in sessions.values():
            ses.pop_alerts()

    def sleep_pump(sessions, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            pump(sessions)
            time.sleep(0.1)

    phases = [("bootstrap", witness.now())]
    cap = witness.Capture()
    cap.start()
    sessions = {}
    server = None
    try:
        # ---- local DHT: seeder + witness --------------------------------
        sessions["seeder"] = make_session("seeder")
        sessions["witness"] = make_session("witness")
        for a in ("seeder", "witness"):
            for b in ("seeder", "witness"):
                if a != b:
                    sessions[a].add_dht_node(("127.0.0.1", PORTS[b]))
        sleep_pump(sessions, 6)
        atp = lt.add_torrent_params()
        atp.ti = ti
        atp.save_path = str(work / "seeder")
        atp.flags = (int(lt.torrent_flags.default_flags)
                     & ~int(lt.torrent_flags.paused)
                     | int(lt.torrent_flags.disable_lsd)
                     | int(lt.torrent_flags.disable_pex))
        seeder = sessions["seeder"].add_torrent(atp)
        end = time.monotonic() + 30
        while time.monotonic() < end and not seeder.status().is_seeding:
            pump(sessions)
            time.sleep(0.1)
        check("seeder_seeding", bool(seeder.status().is_seeding))

        def udp_count(role=None, q=None, src_port=None):
            n = 0
            for p in cap.pkts:
                if p["proto"] != 17:
                    continue
                if src_port is not None and p["sport"] != src_port:
                    continue
                if role is not None and ROLES.get(p["sport"]) != role:
                    continue
                try:
                    m, _ = witness.bdecode(p["payload"])
                except Exception:
                    continue
                if q is not None and m.get(b"q") != q:
                    continue
                n += 1
            return n

        end = time.monotonic() + 25
        while time.monotonic() < end \
                and udp_count(role="seeder", q=b"announce_peer") == 0:
            pump(sessions)
            time.sleep(0.2)
        if udp_count(role="seeder", q=b"announce_peer") == 0:
            sessions["seeder"].dht_announce(lt.sha1_hash(infohash_bytes),
                                            PORTS["seeder"], 0)
            sleep_pump(sessions, 6)
        check("seeder_announced_to_local_dht",
              udp_count(role="seeder", q=b"announce_peer") > 0,
              f"seeder announce_peer packets: "
              f"{udp_count(role='seeder', q=b'announce_peer')}")

        # Raw info bytes from the seeder's own torrent_file: the manifest
        # expectation the API record is judged against.
        sti = seeder.torrent_file()
        raw_info = None
        for meth in ("metadata", "info_section"):
            v = getattr(sti, meth, None)
            v = v() if callable(v) else v
            if isinstance(v, (bytes, bytearray)) and v:
                raw_info = bytes(v)
                break
        check("fixture_info_sha1_matches",
              raw_info is not None
              and hashlib.sha1(raw_info).hexdigest() == infohash)
        expected_manifest = hashlib.sha256(raw_info).hexdigest()

        # ---- synthetic descriptor + engine binding ----------------------
        from btse_s1 import descriptor_infohash
        descriptor = {
            "schema": "btse-s1-synthetic-descriptor/v1",
            "fixture_id": "fixture-e2e",
            "observation": "metadata_verified",
            "piece_length": 16384,
            "files": [{"display_name": "payload.bin",
                       "size_bytes": 1_048_576}],
        }
        synth = descriptor_infohash(descriptor)
        result["details"]["synthetic_infohash"] = synth
        config = {
            "bindings": {synth: {
                "torrent_infohash": infohash,
                "dht_nodes": [["127.0.0.1", PORTS["seeder"]],
                              ["127.0.0.1", PORTS["witness"]]]}},
            "listen_port": PORTS["probe"],
            "save_root": str(work / "probe-save"),
        }
        (work / "engine-config.json").write_text(json.dumps(config))

        # ---- tokens + access server subprocess --------------------------
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            str(ROOT / s) for s in ("s1access", "s1", "s0"))
        tokens_dir = work / "tokens"
        alice_file = work / "alice.token.json"
        operator_file = work / "operator.token.json"
        for out_file, subject, scopes, operator in (
                (alice_file, "alice", "observe,acquire,read,cancel", False),
                (operator_file, "operator", "read", True)):
            cmd = [sys.executable, "-m", "btse_access", "tokens", "issue",
                   "--tokens-dir", str(tokens_dir), "--out", str(out_file),
                   "--subject", subject, "--scopes", scopes]
            if operator:
                cmd.append("--operator")
            proc = subprocess.run(cmd, env=env, capture_output=True,
                                  text=True, timeout=60)
            if proc.returncode != 0:
                raise RuntimeError(f"token issue failed: {proc.stderr}")
        socket_path = work / "run" / "btse.sock"
        server = subprocess.Popen(
            [sys.executable, "-m", "btse_access", "serve",
             "--root", str(work / "store"), "--socket", str(socket_path),
             "--tokens-dir", str(tokens_dir), "--engine", "libtorrent",
             "--engine-config", str(work / "engine-config.json")],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True)
        deadline = time.time() + 30
        while not socket_path.exists():
            if server.poll() is not None:
                raise RuntimeError("server exited early: "
                                   + (server.stdout.read() or ""))
            if time.time() > deadline:
                raise RuntimeError("server socket never appeared")
            time.sleep(0.05)

        # ---- drive the reference client over the socket -----------------
        phases.append(("server_probe", witness.now()))
        from btse_access.client import AccessClient, AccessError
        alice = AccessClient(socket_path, alice_file)
        operator_client = AccessClient(socket_path, operator_file)

        health = alice.health()
        check("health_ok", health.get("status") == "ok"
              and health.get("engine") == "libtorrent", str(health))
        caps = alice.capabilities()
        check("capabilities_engine_libtorrent",
              caps.get("engine") == "libtorrent", str(caps.get("engine")))

        try:
            alice.admit({"schema": "btse-observe-request/v1",
                         "infohash": "ab" * 20, "budget_seconds": 30,
                         "idempotency_key": "e2e-unregistered",
                         "want_metadata": True})
            check("unregistered_infohash_refused", False,
                  "admission accepted an unregistered infohash")
        except AccessError as err:
            check("unregistered_infohash_refused",
                  err.code == "POLICY_BLOCKED"
                  and err.reason == "synthetic_fixture_required",
                  f"{err.code}/{err.reason}")

        admitted = alice.admit(
            {"schema": "btse-observe-request/v1", "infohash": synth,
             "budget_seconds": 45, "idempotency_key": "e2e-1",
             "want_metadata": True},
            descriptor=descriptor, request_id="e2e-admit")
        task_id = admitted["task"]["task_id"]
        check("admit_queued", admitted["task"]["state"] == "QUEUED")
        done = operator_client.run_next()
        check("run_next_verified", done["state"] == "VERIFIED",
              str(done["state"]))
        read = alice.read(task_id)
        record = read["result"]
        result["details"]["observation_record"] = record
        check("record_metadata_verified",
              record["evidence_level"] == "METADATA_VERIFIED",
              record["evidence_level"])
        check("record_manifest_sha256_matches",
              record["metadata"]["manifest_sha256"] == expected_manifest)
        check("record_geometry_matches_fixture",
              record["metadata"]["total_bytes"] == FIXTURE_BYTES
              and record["metadata"]["piece_count"] == 1024
              and record["metadata"]["file_count"] == 1)
        check("record_peers_returned_via_dht_alerts",
              record["work"]["peers_returned"] >= 1,
              f"peers_returned={record['work']['peers_returned']}")
        check("record_peers_contacted",
              record["work"]["peers_contacted"] >= 1,
              f"peers_contacted={record['work']['peers_contacted']}")
        check("record_binds_synthetic_infohash",
              record["infohash"] == synth)

        # ---- store check: does the probe serve stored peers? ------------
        phases.append(("store_check", witness.now()))
        sessions["querier"] = make_session("querier")
        sessions["querier"].add_dht_node(("127.0.0.1", PORTS["probe"]))
        sleep_pump(sessions, 4)
        sessions["querier"].dht_get_peers(lt.sha1_hash(infohash_bytes))
        sleep_pump(sessions, 12)
    except Exception as exc:  # recorded, never hidden; witness still judged
        result["error"] = f"{type(exc).__name__}: {exc}"
        check("driver_completed_without_error", False, result["error"])
    finally:
        if server is not None:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
        result["capture_stats"] = cap.finish()
        result["lo_counters_end"] = witness.lo_counters()
        result["capture_packet_count"] = len(cap.pkts)
        result["non_loopback_packets"] = [
            {"proto": p["proto"], "src": p["src"], "dst": p["dst"]}
            for p in cap.pkts
            if not (p["src"].startswith("127.") and p["dst"].startswith("127."))]
        udp = witness.summarise_udp(cap.pkts, phases, ROLES, infohash_bytes)
        tcp = witness.summarise_tcp(cap.pkts, phases, ROLES)
        result["udp_dht"] = udp
        result["tcp_flows"] = tcp

    # ---- packet-witness assertions ---------------------------------------
    probe_port = PORTS["probe"]
    announce = sum(1 for m in udp["messages"]
                   if m.get("q") == "announce_peer"
                   and m["src"] == f"127.0.0.1:{probe_port}")
    check("witness_probe_announce_peer_zero", announce == 0,
          f"probe announce_peer packets: {announce}")
    values_from_probe = sum(m.get("r_values_count", 0) for m in udp["messages"]
                            if m["src"] == f"127.0.0.1:{probe_port}")
    check("witness_probe_values_served_zero", values_from_probe == 0,
          f"values in replies from probe: {values_from_probe}")
    get_peers_from_probe = sum(1 for m in udp["messages"]
                               if m.get("q") == "get_peers"
                               and m["src"] == f"127.0.0.1:{probe_port}")
    check("witness_probe_get_peers_read_only",
          get_peers_from_probe >= 1
          and all(m.get("ro") == 1 for m in udp["messages"]
                  if m.get("q") == "get_peers"
                  and m["src"] == f"127.0.0.1:{probe_port}"),
          f"probe get_peers packets: {get_peers_from_probe}")
    values_to_probe = sum(m.get("r_values_count", 0) for m in udp["messages"]
                          if m["dst"] == f"127.0.0.1:{probe_port}")
    check("witness_values_replies_reached_probe", values_to_probe >= 1,
          f"values in replies to probe: {values_to_probe}")
    piece_bytes = 0
    requested_bytes = 0
    for flow in tcp:
        if probe_port in (flow["sport"], flow["dport"]):
            piece_bytes += flow["bt"].get("piece_payload_bytes", 0)
            requested_bytes += flow["bt"].get("requested_payload_bytes", 0)
    check("witness_probe_payload_zero", piece_bytes == 0
          and requested_bytes == 0,
          f"piece bytes on probe flows: {piece_bytes}, "
          f"requested bytes: {requested_bytes}")
    drops = result["capture_stats"].get("af_packet_drops")
    check("witness_capture_drops_zero", drops == 0, f"drops: {drops}")
    check("witness_no_non_loopback_packets",
          result["non_loopback_packets"] == [],
          f"non-loopback packets: {len(result['non_loopback_packets'])}")
    saved = [p for p in (work / "probe-save").rglob("*") if p.is_file()]
    check("probe_save_dir_empty", saved == [], f"files: {saved}")

    result["verdict"] = "PASS" if all(A.values()) else "FAIL"
    Path(args.out).write_text(json.dumps(result, indent=2, default=str))
    print(f"verdict: {result['verdict']} "
          f"({sum(A.values())}/{len(A)} assertions PASS)")
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
