"""Independent real worker crash and single-writer failure qualification on public loopback."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

from rdte.r65.test_full_transfer import fixture_files, manifest

BIN = os.environ.get("BTSE_R66_CONTROL","")


class RealCrashRecovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BIN or Path(BIN).name != "btse-r66-control" or os.environ.get("BTSE_R66_GENERATED_ONLY") != "1":
            raise RuntimeError("Only generated public R66 test runner allowed")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="btse-r66-crash-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.work = self.root / "work"
        self.work.mkdir()
        doc, raw, _ = manifest(fixture_files())
        self.doc = doc
        self.manifest_path = self.root / "manifest.json"
        self.manifest_path.write_text(json.dumps(doc, sort_keys=True) + "\n")
        self.attempted = "crash-fixture"

    def cmd(self, op, epoch=1, attempt=0):
        return [BIN, "--op", op, "--state-dir", str(self.state),
                "--manifest", str(self.manifest_path), "--request", self.attempted,
                "--epoch", str(epoch), "--attempt", str(attempt),
                "--stage", str(self.work / "staging")]

    def go(self, op, *, ok=True, epoch=1, attempt=0):
        cp = subprocess.run(self.cmd(op,epoch=epoch,attempt=attempt),capture_output=True,
                            text=True, timeout=15)
        if ok:
            self.assertEqual(cp.returncode, 0, cp.stderr)
            return json.loads(cp.stdout)
        self.assertNotEqual(cp.returncode, 0, f"unexpected {op} success: {cp.stdout}")
        self.assertEqual(cp.stdout.strip(),"")
        return None

    def test_actual_libtorrent_child_sigkill_to_unknown_without_automatic_retry(self):
        self.go("prepare")
        claim = self.go("claim")
        self.assertEqual(claim["attempt"],1)
        marker = self.root / "seen-piece.json"
        worker = subprocess.Popen(
            ["/usr/bin/python3","-m","rdte.r66.crash_worker",
             "--root",str(self.work),"--marker",str(marker)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=dict(os.environ,BTSE_R66_GENERATED_ONLY="1"))
        try:
            until = time.monotonic() + 30
            while not marker.exists() and time.monotonic() < until:
                if worker.poll() is not None:
                    _, err = worker.communicate(timeout=2)
                    self.fail(f"worker unexpectedly exited: {err[:2500]}")
                time.sleep(.04)
            self.assertTrue(marker.exists(), "no actual libtorrent piece acquired before kill")
            witnessed = json.loads(marker.read_text())
            self.assertGreater(witnessed["seen_pieces"],0)
            self.assertLess(witnessed["seen_pieces"],witnessed["total_pieces"],
                            "kill-point was after full torrent completion")
            self.assertEqual(witnessed["classification"],"GENERATED_ONLY_KILL_POINT")
            worker.kill()
            worker.communicate(timeout=5)
            self.assertEqual(worker.returncode,-9)
        finally:
            if worker.poll() is None:
                worker.kill()
                worker.communicate(timeout=5)
        self.assertFalse((self.work/"staging").exists(), "crashed worker staged unverified data")
        rec = self.go("recover-exclusive")
        self.assertEqual(rec["state"],"UNKNOWN")
        self.assertEqual(rec["attempt"],1)
        self.go("claim",ok=False)
        self.go("finish",ok=False,attempt=1)
        self.assertEqual(self.go("status")["state"],"UNKNOWN")
        snapshot = json.loads((self.state/"tasks.json").read_text())
        self.assertIn("UNKNOWN",[v["State"] for v in snapshot["Snapshot"]["Jobs"].values()])
        evidence = os.environ.get("BTSE_R66_EVIDENCE_DIR")
        if evidence:
            target = Path(evidence)
            target.mkdir(parents=True,exist_ok=True)
            result = {
                "schema":"btse-r66-actual-child-crash/v1",
                "classification":"HOSTED_REAL_WIRE_KILL_UNKNOWN_NO_RETRY",
                "pieces_witnessed_before_kill":witnessed["seen_pieces"],
                "total_pieces":witnessed["total_pieces"],
                "child_sigkill":True,"partial_torrent_at_kill":True,
                "journal_after_recover":"UNKNOWN",
                "automatic_requeue":False,"verified_staging":False,
                "native_truenas_executed":False,"hlib_grant_proven":False,
                "production_ready":False,
            }
            (target/"crash-recovery.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")

    def test_concurrent_claim_single_writer_exactly_one_wins(self):
        self.go("prepare")
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(lambda _:subprocess.run(
                self.cmd("claim"), capture_output=True,text=True,timeout=12),range(8)))
        wins = [cp for cp in outcomes if cp.returncode==0]
        self.assertEqual(len(wins),1,[(cp.returncode,cp.stderr[:120]) for cp in outcomes])
        self.assertEqual(json.loads(wins[0].stdout)["attempt"],1)
        self.assertEqual(self.go("status")["state"],"RUNNING")
        self.assertEqual(self.go("recover-exclusive")["state"],"UNKNOWN")

    def test_symlinked_lock_and_state_root_refused(self):
        external = self.root / "other"
        external.write_bytes(b"untouched")
        (self.state/".btse-r66.lock").symlink_to(external)
        self.go("prepare",ok=False)
        self.assertEqual(external.read_bytes(),b"untouched")
        self.assertFalse((self.state/"tasks.json").exists())
        (self.state/".btse-r66.lock").unlink()
        linked = self.root / "state-link"
        linked.symlink_to(self.state, target_is_directory=True)
        cmd = self.cmd("prepare")
        cmd[cmd.index("--state-dir")+1] = str(linked)
        cp = subprocess.run(cmd,capture_output=True,text=True,timeout=10)
        self.assertNotEqual(cp.returncode,0)
        self.assertFalse((self.state/"tasks.json").exists())

    def test_cancelled_running_task_cannot_finish_or_claim(self):
        self.go("prepare")
        claim = self.go("claim")
        self.assertEqual(self.go("cancel")["state"],"CANCELLED")
        self.go("claim",ok=False)
        self.go("finish",ok=False,attempt=claim["attempt"])
        self.assertEqual(self.go("status")["state"],"CANCELLED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
