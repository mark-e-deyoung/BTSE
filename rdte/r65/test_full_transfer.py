#!/usr/bin/env python3
"""R65: actual libtorrent payload transfer, only generated fixtures on isolated loopback.

Functional hosted RDT&E, NOT the BTSE production engine, network permission,
HLIB grant, native TrueNAS admission, or a scheduler. The engine is upstream
libtorrent; this script never implements BitTorrent's wire protocol.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import tempfile
import time
import unittest

import libtorrent as lt

SCHEMA = "btse-r65-local-peer-transfer/v1"
PIECE_LENGTH = 16 * 1024
MAX_BYTES = 8 * 1024 * 1024
WAIT_SECS = 45
SESSION = {
    "listen_interfaces": "127.0.0.1:0",
    "outgoing_interfaces": "127.0.0.1",
    "enable_dht": False,
    "enable_lsd": False,
    "enable_upnp": False,
    "enable_natpmp": False,
    "enable_incoming_utp": False,
    "enable_outgoing_utp": False,
}


class Refused(ValueError):
    pass


def require(condition: bool, code: str) -> None:
    if not condition:
        raise Refused(code)


def fixture_files() -> list[tuple[str, bytes]]:
    # No redistributed media, personal files or private workloads.
    return [
        ("catalog/readme.txt", b"Generated local-peer protocol fixture.\n" * 17),
        ("catalog/checksums.bin", bytes(range(256)) * 37),
        ("payload.bin", random.Random(65012).randbytes(2 * 1024 * 1024 + 97)),
    ]


def safe_name(name: str) -> bool:
    if not isinstance(name, str) or not name or len(name) > 160 or "\\" in name:
        return False
    return all(part not in ("", ".", "..") and not part.startswith(".") and
               part[-1] not in (" ", ".") and len(part) <= 64 and
               all(ch.isascii() and (ch.isalnum() or ch in "._-") for ch in part)
               for part in name.split("/"))


def manifest(files: list[tuple[str, bytes]]) -> tuple[dict, bytes, lt.torrent_info]:
    require(len(files) > 0 and len(files) <= 8, "FILE_INVENTORY_REFUSED")
    require(all(safe_name(name) and isinstance(data, bytes) and data
                for name, data in files), "FILE_PATH_OR_BYTES_REFUSED")
    names = [name for name, _ in files]
    require(len(set(names)) == len(names), "DUPLICATE_FILE_PATH_REFUSED")
    raw = b"".join(data for _, data in files)
    require(0 < len(raw) <= MAX_BYTES, "TRANSFER_BUDGET_REFUSED")
    hashes = [hashlib.sha1(raw[i:i + PIECE_LENGTH]).digest()
              for i in range(0, len(raw), PIECE_LENGTH)]
    info = {
        b"name": b"generated",
        b"piece length": PIECE_LENGTH,
        b"pieces": b"".join(hashes),
        b"files": [
            {b"length": len(data),
             b"path": [s.encode("ascii") for s in name.split("/")]}
            for name, data in files
        ],
    }
    encoded = lt.bencode(info)
    ti = lt.torrent_info(lt.bencode({b"info": info}))
    require(bytes(ti.metadata()) == encoded, "LIBTORRENT_METADATA_DRIFT")
    doc = {
        "schema": "btse-r65-generated-manifest/v1",
        "info_sha1": hashlib.sha1(encoded).hexdigest(),
        "info_sha256": hashlib.sha256(encoded).hexdigest(),
        "piece_length": PIECE_LENGTH,
        "piece_sha1": [h.hex() for h in hashes],
        "total_bytes": len(raw),
        "files": [
            {"name": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in files
        ],
        "generated_only": True,
    }
    return doc, raw, ti


def verify_staging(stage: Path, expected: dict) -> dict:
    require(isinstance(expected, dict) and expected.get("generated_only") is True
            and expected.get("schema") == "btse-r65-generated-manifest/v1",
            "UNTRUSTED_MANIFEST_REFUSED")
    rows = expected.get("files")
    require(isinstance(rows, list) and 0 < len(rows) <= 8, "STAGE_INVENTORY_REFUSED")
    require(stage.is_dir() and not stage.is_symlink(), "STAGING_ROOT_REFUSED")
    relative = []
    content = []
    for row in rows:
        require(isinstance(row, dict) and safe_name(row.get("name")),
                "STAGING_PATH_REFUSED")
        name = row["name"]
        p = stage / "generated" / name
        require(p.is_file() and not p.is_symlink(), "STAGING_FILE_MISSING")
        data = p.read_bytes()
        require(type(row.get("bytes")) is int and len(data) == row["bytes"] and
                hashlib.sha256(data).hexdigest() == row.get("sha256"),
                "STAGING_DIGEST_MISMATCH")
        relative.append("generated/" + name)
        content.append(data)
    expected_paths = set(relative)
    real_paths = {
        p.relative_to(stage).as_posix()
        for p in stage.rglob("*")
        if p.is_file() or p.is_symlink()
    }
    require(real_paths == expected_paths, "STAGING_UNEXPECTED_FILE")
    payload = b"".join(content)
    require(len(payload) == expected.get("total_bytes"), "STAGING_TOTAL_MISMATCH")
    piece_length = expected.get("piece_length")
    require(type(piece_length) is int and 4096 <= piece_length <= 1 << 20,
            "STAGING_PIECE_GEOMETRY_REFUSED")
    actual_pieces = [
        hashlib.sha1(payload[i:i + piece_length]).hexdigest()
        for i in range(0, len(payload), piece_length)
    ]
    require(actual_pieces == expected.get("piece_sha1"), "STAGING_PIECE_MISMATCH")
    return {
        "schema": "btse-r65-staging-verification/v1",
        "piece_count": len(actual_pieces),
        "verified_bytes": len(payload),
        "files": len(relative),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "all_pieces_verified": True,
    }


def wait_until(predicate, label: str, duration: float = WAIT_SECS):
    end = time.monotonic() + duration
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.06)
    raise Refused("TIMEOUT_" + label.upper())


def params(ti, save: Path, seeding: bool):
    p = lt.add_torrent_params()
    p.ti = ti
    p.save_path = str(save)
    p.flags &= ~lt.torrent_flags.auto_managed
    p.flags &= ~lt.torrent_flags.paused
    if seeding:
        p.flags |= lt.torrent_flags.seed_mode
    return p


def run_loopback(root: Path, files: list[tuple[str, bytes]],
                 *, budget_bytes: int = MAX_BYTES, on_progress=None, on_poll=None,
                 fixture_upload_limit: int | None = None,
                 fixture_piece_window: int | None = None) -> dict:
    expected, raw, ti = manifest(files)
    # This gate is BEFORE any session or network connection is created.
    require(type(budget_bytes) is int and 0 < budget_bytes <= MAX_BYTES and
            budget_bytes >= len(raw), "TRANSFER_BUDGET_REFUSED")
    require(fixture_upload_limit is None or
            (type(fixture_upload_limit) is int and 16*1024 <= fixture_upload_limit <= 256*1024),
            "FIXTURE_RATE_BUDGET_REFUSED")
    require(fixture_piece_window is None or
            (type(fixture_piece_window) is int and
             1 <= fixture_piece_window < ti.num_pieces()),
            "FIXTURE_PIECE_WINDOW_REFUSED")
    root = Path(root)
    require(root.is_dir() and not root.is_symlink(), "OWNED_ROOT_REFUSED")
    seedpath = root / "seed"
    seedpath.mkdir(mode=0o700)
    for name, data in files:
        p = seedpath / "generated" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    downpath = root / "download"
    downpath.mkdir(mode=0o700)
    seeder_settings = dict(SESSION)
    if fixture_upload_limit is not None:
        seeder_settings["upload_rate_limit"] = fixture_upload_limit
    seed = lt.session(seeder_settings)
    downloader = lt.session(SESSION)
    sh = None
    h = None
    start = time.monotonic()
    events: list[dict] = []
    next_pulse = start
    seen_peer = False
    max_verified_pieces = 0
    try:
        sh = seed.add_torrent(params(ti, seedpath, True))
        wait_until(lambda: sh.status().is_seeding and seed.listen_port() > 0,
                   "SEED_READINESS")
        down_params = params(ti, downpath, False)
        if fixture_piece_window is not None:
            # Positive peer transfer in this fault-arm is restricted to the
            # first N pieces, so an instantaneous fast loopback connection
            # cannot silently complete the whole torrent before SIGKILL.
            down_params.piece_priorities = [
                7 if i < fixture_piece_window else 0 for i in range(ti.num_pieces())
            ]
        h = downloader.add_torrent(down_params)
        if fixture_piece_window is not None:
            wait_until(lambda: list(h.get_piece_priorities()) ==
                       [7 if i < fixture_piece_window else 0 for i in range(ti.num_pieces())],
                       "PIECE_WINDOW_BOUND")
        h.connect_peer(("127.0.0.1", seed.listen_port()))
        while True:
            status = h.status()
            have = sum(bool(h.have_piece(i)) for i in range(ti.num_pieces()))
            now = time.monotonic()
            # Optional cooperative worker pulse, distinct from progress.
            if on_poll is not None:
                on_poll()
            seen_peer = seen_peer or status.num_peers > 0
            if have > max_verified_pieces:
                max_verified_pieces = have
                events.append({
                    "kind": "progress", "verified_piece_count": have,
                    "total_pieces": ti.num_pieces(), "elapsed_ms": int((now-start)*1000),
                })
                if on_progress is not None:
                    on_progress(have, ti.num_pieces())
            if now >= next_pulse:
                # Read-only observer sampling; does NOT establish worker
                # heartbeat, grant, or correct end-to-end effects.
                events.append({
                    "kind": "observer_sample", "connected_peers": int(status.num_peers),
                    "verified_piece_count": have,
                    "total_pieces": ti.num_pieces(), "elapsed_ms": int((now-start)*1000),
                })
                next_pulse = now + .25
            if status.is_seeding and have == ti.num_pieces():
                break
            if now - start > WAIT_SECS:
                raise Refused("TIMEOUT_FULL_PAYLOAD")
            time.sleep(.06)
        down_bytes = int(h.status().total_payload_download)
        seed_bytes = int(sh.status().total_payload_upload)
        # A tiny loopback torrent may complete between polling intervals and
        # disconnect immediately. Require TWO independent libtorrent session
        # byte counters, rather than a sampled instantaneous peer count.
        require(down_bytes >= len(raw) and seed_bytes >= len(raw),
                "NO_BIDIRECTIONAL_PEER_PAYLOAD_EVIDENCE")
        # Independent filesystem readback, not a transfer-completion self report.
        for name, data in files:
            path = downpath / "generated" / name
            require(path.is_file() and path.read_bytes() == data,
                    "DOWNLOADED_FILE_MISMATCH")
        stage = root / "staging"
        require(not stage.exists(), "STAGING_ALREADY_EXISTS")
        stage.mkdir(mode=0o700)
        for name, _ in files:
            src = downpath / "generated" / name
            dest = stage / "generated" / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
        staged = verify_staging(stage, expected)
        report = {
            "schema": SCHEMA, "classification": "HOSTED_REAL_LOOPBACK_FULL_PAYLOAD_NOT_PRODUCT",
            "engine": "libtorrent", "engine_version": lt.version,
            "session_isolated_loopback": True, "external_tracker_or_dht": False,
            "info_sha1": expected["info_sha1"],
            "info_sha256": expected["info_sha256"],
            "file_count": staged["files"],
            "piece_count": staged["piece_count"],
            "verified_bytes": staged["verified_bytes"],
            "downloaded_payload_bytes": down_bytes,
            "seed_uploaded_payload_bytes": seed_bytes,
            "staged_sha256": staged["sha256"],
            "all_piece_hashes_verified_independently": True,
            "all_file_hashes_verified_independently": True,
            "local_peer_witnessed": seen_peer,
            "local_peer_transfer_witnessed_from_both_sessions": True,
            "events": events,
            "native_truenas_executed": False, "hlib_grant_proven": False,
            "gateway_egress_proven": False, "task_service_integrated": False,
            "production_ready": False,
        }
        return report
    finally:
        if h is not None:
            downloader.remove_torrent(h)
        if sh is not None:
            seed.remove_torrent(sh)
        # Exact owned sessions and generated fixture tree are retired
        # by this test process; no claim about native platform cleanup.


class FullPayloadTests(unittest.TestCase):
    def test_complete_real_wire_loopback_multifile_staged(self):
        with tempfile.TemporaryDirectory(prefix="btse-r65-generated-") as tmp:
            report = run_loopback(Path(tmp), fixture_files())
            self.assertTrue(report["local_peer_transfer_witnessed_from_both_sessions"])
            self.assertGreaterEqual(report["seed_uploaded_payload_bytes"],report["verified_bytes"])
            self.assertEqual(report["file_count"], 3)
            self.assertGreater(report["piece_count"], 128)
            self.assertGreaterEqual(report["downloaded_payload_bytes"], report["verified_bytes"])
            self.assertEqual(report["classification"], "HOSTED_REAL_LOOPBACK_FULL_PAYLOAD_NOT_PRODUCT")
            self.assertTrue(report["all_piece_hashes_verified_independently"])
            self.assertFalse(report["task_service_integrated"])
            self.assertFalse(report["production_ready"])
            self.assertTrue(any(x["kind"] == "progress" for x in report["events"]))
            evidence = os.getenv("BTSE_R65_EVIDENCE_DIR")
            if evidence:
                path = Path(evidence)
                path.mkdir(exist_ok=True, parents=True)
                (path / "full-transfer.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    def test_undersized_budget_refused_before_network(self):
        with tempfile.TemporaryDirectory(prefix="btse-r65-budget-") as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(Refused, "TRANSFER_BUDGET_REFUSED"):
                run_loopback(root, fixture_files(), budget_bytes=512)
            self.assertEqual(list(root.iterdir()), [])

    def test_stage_corruption_and_deleted_file_refused(self):
        with tempfile.TemporaryDirectory(prefix="btse-r65-corrupt-") as tmp:
            root = Path(tmp)
            files = fixture_files()
            m, _, _ = manifest(files)
            stage = root / "staging"
            stage.mkdir()
            for name, data in files:
                p = stage / "generated" / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            self.assertTrue(verify_staging(stage, m)["all_pieces_verified"])
            tampered = stage / "generated" / files[-1][0]
            contents = tampered.read_bytes()
            tampered.write_bytes(b"X" + contents[1:])
            with self.assertRaisesRegex(Refused, "STAGING_DIGEST_MISMATCH"):
                verify_staging(stage, m)
            tampered.unlink()
            with self.assertRaisesRegex(Refused, "STAGING_FILE_MISSING"):
                verify_staging(stage, m)

    def test_traversal_and_inventory_refused(self):
        files = fixture_files()
        for unsafe in ("../escape", "/absolute", "sub/../escape", "a\\b", ".hidden", "test:alt"):
            with self.subTest(unsafe=unsafe), self.assertRaisesRegex(
                Refused, "FILE_PATH_OR_BYTES_REFUSED"
            ):
                manifest([(unsafe, b"safe")])
        with self.assertRaisesRegex(Refused, "DUPLICATE_FILE_PATH_REFUSED"):
            manifest([files[0], files[0]])

    def test_complete_manifest_geometry_and_infohash(self):
        expected, raw, ti = manifest(fixture_files())
        self.assertEqual(expected["total_bytes"], len(raw))
        self.assertEqual(expected["info_sha1"],
                         hashlib.sha1(bytes(ti.metadata())).hexdigest())
        self.assertEqual(expected["info_sha256"],
                         hashlib.sha256(bytes(ti.metadata())).hexdigest())
        self.assertEqual(len(expected["piece_sha1"]), ti.num_pieces())


if __name__ == "__main__":
    unittest.main(verbosity=2)
