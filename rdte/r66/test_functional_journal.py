"""R66 real loopback acquisition + EXISTING Go R26 task journal, generated only.

Each Go journal call is a distinct OS process reopening the same durable state.
No real HLIB grant, actual native TrueNAS admission, or provider egress exists.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

from rdte.r65.test_full_transfer import fixture_files, manifest, run_loopback

BIN = os.environ.get("BTSE_R66_CONTROL", "")


class FunctionalTaskJournal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BIN or not Path(BIN).is_absolute() or Path(BIN).name != "btse-r66-control":
            raise RuntimeError("BTSE_R66_CONTROL must be exact hosted test executable")
        if os.environ.get("BTSE_R66_GENERATED_ONLY") != "1":
            raise RuntimeError("Synthetic gate missing")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="btse-r66-task-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.work = self.root / "work"
        self.work.mkdir()
        self.files = fixture_files()
        self.manifest_data, self.raw, self.ti = manifest(self.files)
        self.mfile = self.root / "manifest.json"
        self.mfile.write_text(json.dumps(self.manifest_data, sort_keys=True) + "\n")
        self.request = "task-main"

    def go(self, operation, *, epoch=1, attempt=0, manifest_path=None, stage=None,
           request=None, success=True):
        cmd = [BIN, "--op", operation, "--state-dir", str(self.state),
               "--manifest", str(manifest_path or self.mfile), "--request",
               request or self.request, "--epoch", str(epoch),
               "--attempt", str(attempt), "--stage", str(stage or self.work / "staging")]
        completed = subprocess.run(cmd, check=False, capture_output=True, text=True,
                                   timeout=15, env=dict(os.environ, BTSE_R66_GENERATED_ONLY="1"))
        if success:
            self.assertEqual(completed.returncode, 0,
                             f"{operation}: {completed.stderr[:400]} {completed.stdout[:400]}")
            response = json.loads(completed.stdout)
            self.assertTrue(response["synthetic_only"])
            self.assertFalse(response["native_executed"])
            self.assertFalse(response["authority_admitted"])
            self.assertFalse(response["auto_retry_authorized"])
            return response
        self.assertNotEqual(completed.returncode, 0, f"{operation}: unsafe success")
        self.assertEqual(completed.stdout.strip(), "")
        self.assertIn("R66_RECONCILE_OR_REFUSE", completed.stderr)
        return None

    def test_actual_complete_torrent_task_journal_across_processes(self):
        self.assertEqual(self.go("prepare")["state"], "QUEUED")
        self.assertEqual(self.go("prepare")["state"], "QUEUED")
        claim = self.go("claim")
        self.assertEqual(claim["state"], "RUNNING")
        attempt = claim["attempt"]
        self.assertEqual(attempt, 1)
        self.assertEqual(self.go("status")["state"], "RUNNING")
        self.go("claim", success=False)
        transfer = run_loopback(self.work, self.files)
        self.assertTrue(transfer["local_peer_transfer_witnessed_from_both_sessions"])
        self.assertEqual(transfer["downloaded_payload_bytes"],
                         transfer["seed_uploaded_payload_bytes"])
        self.assertEqual(transfer["verified_bytes"], len(self.raw))
        finish = self.go("finish", attempt=attempt)
        self.assertEqual(finish["state"], "VERIFIED")
        self.assertEqual(finish["verified_bytes"], len(self.raw))
        self.assertEqual(finish["digest"], hashlib.sha256(self.raw).hexdigest())
        # New OS process, independent reopening of the persisted Go R26 journal.
        reopened = self.go("status")
        self.assertEqual(reopened["state"], "VERIFIED")
        self.assertEqual(reopened["attempt"], 1)
        self.assertEqual(reopened["digest"], transfer["staged_sha256"])
        self.assertEqual(self.go("prepare")["state"], "VERIFIED")
        self.go("claim", success=False)
        self.go("finish", attempt=attempt, success=False)
        evidence = os.environ.get("BTSE_R66_EVIDENCE_DIR")
        if evidence:
            out = Path(evidence)
            out.mkdir(parents=True, exist_ok=True)
            data = {
                "schema": "btse-r66-functional-task-evidence/v1",
                "classification": "HOSTED_REAL_TRANSFER_WITH_R26_JOURNAL_NOT_NATIVE",
                "go_journal_persisted": True,
                "task_idempotent": True,
                "attempt": attempt,
                "terminal_state": reopened["state"],
                "source_info_sha1": self.manifest_data["info_sha1"],
                "payload_bytes": len(self.raw),
                "piece_count": transfer["piece_count"],
                "seed_uploaded_payload_bytes": transfer["seed_uploaded_payload_bytes"],
                "peer_downloaded_payload_bytes": transfer["downloaded_payload_bytes"],
                "staged_sha256": transfer["staged_sha256"],
                "journal_digest": reopened["digest"],
                "native_truenas_executed": False, "hlib_grant_proven": False,
                "gateway_egress_proven": False, "production_ready": False,
            }
            (out / "task-transfer.json").write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")

    def test_stage_corruption_and_extra_payload_cannot_finish(self):
        self.go("prepare")
        claim = self.go("claim")
        stage = self.work / "staging" / "generated"
        stage.mkdir(parents=True)
        for name, data in self.files:
            dest = stage / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        altered = stage / self.files[-1][0]
        before = altered.read_bytes()
        altered.write_bytes(b"X" + before[1:])
        self.go("finish", attempt=claim["attempt"], success=False)
        altered.write_bytes(before)
        extra = stage / "rogue.bin"
        extra.write_bytes(b"unadmitted")
        self.go("finish", attempt=claim["attempt"], success=False)
        extra.unlink()
        self.assertEqual(self.go("status")["state"], "RUNNING")
        self.assertEqual(self.go("finish", attempt=claim["attempt"])["state"], "VERIFIED")

    def test_stale_epoch_does_not_finish_verified_payload(self):
        self.go("prepare")
        claim = self.go("claim")
        stage = self.work / "staging" / "generated"
        stage.mkdir(parents=True)
        for name, data in self.files:
            dest = stage / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        self.assertEqual(self.go("rotate", epoch=2)["state"], "SYNTHETIC_EPOCH_RECORDED")
        self.go("finish", attempt=claim["attempt"], success=False)
        self.go("status", success=False)
        self.go("claim", epoch=2, success=False)
        persisted = json.loads((self.state / "tasks.json").read_text())
        states = [r["State"] for r in persisted["Snapshot"]["Jobs"].values()]
        self.assertIn("REVOKED", states)

    def test_conflicting_same_request_manifest_refused(self):
        self.go("prepare")
        different = json.loads(self.mfile.read_text())
        different["files"][0]["sha256"] = "e" * 64
        altered = self.root / "altered-manifest.json"
        altered.write_text(json.dumps(different, sort_keys=True) + "\n")
        self.go("prepare", manifest_path=altered, success=False)
        self.assertEqual(self.go("status")["state"], "QUEUED")

    def test_recover_exclusive_marks_running_unknown_not_auto_requeued(self):
        self.go("prepare")
        self.go("claim")
        self.assertEqual(self.go("recover-exclusive")["state"], "UNKNOWN")
        self.go("claim", success=False)
        self.go("finish", attempt=1, success=False)
        self.assertEqual(self.go("status")["state"], "UNKNOWN")


    def test_persisted_journal_tamper_refused_without_recovery_or_retry(self):
        self.go("prepare")
        path = self.state / "tasks.json"
        original = path.read_bytes()
        doc = json.loads(original)
        self.assertEqual(len(doc["Snapshot"]["Jobs"]),1)
        key = next(iter(doc["Snapshot"]["Jobs"]))
        doc["Snapshot"]["Jobs"][key]["State"] = "VERIFIED"
        corrupted = json.dumps(doc, sort_keys=True).encode()+b"\n"
        self.assertNotEqual(corrupted, original)
        path.write_bytes(corrupted)
        self.go("status", success=False)
        self.go("recover-exclusive", success=False)
        self.go("claim", success=False)
        self.assertEqual(path.read_bytes(),corrupted)
        self.assertFalse((self.work/"staging").exists())

    def test_stage_symlink_is_not_accepted_as_verified_data(self):
        self.go("prepare")
        claimed = self.go("claim")
        stage = self.work / "staging" / "generated"
        stage.mkdir(parents=True)
        for name, data in self.files:
            target = stage / name
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(data)
        link = stage / self.files[-1][0]
        safe_external = self.root / "outside.bin"
        safe_external.write_bytes(link.read_bytes())
        link.unlink()
        link.symlink_to(safe_external)
        self.go("finish", attempt=claimed["attempt"], success=False)
        self.assertEqual(self.go("status")["state"],"RUNNING")
        self.assertEqual(safe_external.read_bytes(),self.files[-1][1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
