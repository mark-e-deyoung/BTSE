"""Actual hosted 4-task lifecycle and independent restart readback."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from rdte.r72.batch import run_batch, run_task, SCOPE
from rdte.r72.common import ATTEMPT, gate, policy
from rdte.r67.functional_trace import Refused

class BatchTests(unittest.TestCase):
    def test_four_tasks_two_waves_live_and_fresh_process_replay(self):
        foundry=Path(os.environ["BTSE_R72_FOUNDRY"])
        control=Path(os.environ["BTSE_R72_CONTROL"])
        source=os.environ["BTSE_R72_SOURCE"]
        with tempfile.TemporaryDirectory(prefix="btse-r72-owned-") as tmp:
            root=Path(tmp)
            out=Path(os.environ["BTSE_R72_EVIDENCE_DIR"])
            try:
                report=run_batch(root,foundry,control,source)
            finally:
                # Preserve bounded original logs even on failure, before temporary root cleanup.
                for own in root.iterdir():
                    for file in ("foundry.jsonl","anchor.json"):
                        item=own/file
                        if item.is_file() and item.stat().st_size<=1024*1024:
                            (out/(own.name+"-"+file)).write_bytes(item.read_bytes())
            self.assertEqual(report["classification"],SCOPE)
            rows={r["task"]:r for r in report["tasks"]}
            self.assertEqual({k:r["state"] for k,r in rows.items()},
                {"complete-a":"VERIFIED","interrupted":"UNKNOWN",
                 "complete-b":"VERIFIED","cancelled":"CANCELLED"})
            self.assertEqual(len({r["work_id"] for r in rows.values()}),4)
            self.assertEqual(len({r["attempt_id"] for r in rows.values()}),4)
            self.assertTrue(all(r["child_retired"] and r["observed_recent_worker"] and
                r["first_worker_pulse_precedes_progress"] and r["waiting_pulses_without_progress"]>=2 and
                r["duplicate_claim_refused"] and
                r["terminal_reclaim_refused"] and r["idempotent_prepare"] and
                r["history"]=="HISTORICAL_ONLY" and r["historical_worker_freshness"]!="RECENT"
                for r in rows.values()))
            for name in ("complete-a","complete-b"):
                self.assertEqual(rows[name]["verified_bytes"],2107384)
                self.assertEqual(rows[name]["digest"],"96cbb5fd8b5f41ef241030923772c963b356c37e16cee41dc01f3de891d15caf")
                self.assertGreaterEqual(rows[name]["worker_pulses"],2)
            for name,code in (("interrupted",-9),("cancelled",-15)):
                self.assertEqual(rows[name]["child_exit"],code)
                self.assertIn(rows[name]["partial_pieces"],(1,2))
                self.assertFalse(rows[name]["worker_terminal_reported"])
            # New independent process: original R68 snapshot, not report JSON.
            for name,row in rows.items():
                own=root/name
                cp=subprocess.run([sys.executable,"-m","rdte.r68.status",
                    "--control",str(control),"--state-dir",str(own/"state"),
                    "--manifest",str(own/"manifest.json"),"--stage",str(own/"work"/"staging"),
                    "--journal",str(own/"foundry.jsonl"),"--anchor",str(own/"anchor.json"),
                    "--foundry",str(foundry),"--work",name,"--attempt-label",ATTEMPT,
                    "--request",name,"--source-sha",source],capture_output=True,text=True,timeout=15)
                self.assertEqual(cp.returncode,0,cp.stderr)
                snap=json.loads(cp.stdout)
                self.assertEqual(snap["task_state"],row["state"])
                self.assertEqual(snap["attempt_id"],row["attempt_id"])
                self.assertEqual(snap["task_digest"],row["digest"])
                self.assertFalse(snap["retry_authorized"])
            with self.assertRaises(FileExistsError):
                run_task(root,"complete-a",foundry,control,source)
            with self.assertRaisesRegex(Refused,"BATCH_ROOT_NOT_EMPTY"):
                run_batch(root,foundry,control,source)
            report["fresh_process_status_replay"]=4
            report["duplicate_batch_refused"]=True
            report["duplicate_task_refused"]=True
            (out/"batch.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")

class GuardTests(unittest.TestCase):
    def test_adjustable_heartbeat_and_log_bounds(self):
        for s in (1,3,5):
            p=policy(s,"error")
            self.assertEqual(p["heartbeat_interval_s"],s)
            self.assertEqual(p["stale_after_s"],s*3)
        for s in (0,6,True):
            with self.assertRaisesRegex(Refused,"POLICY_REFUSED"): policy(s)
        with self.assertRaisesRegex(Refused,"POLICY_REFUSED"): policy(1,"unknown")

    def test_source_and_environment_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            old=os.environ.get("BTSE_R72_GENERATED_ONLY")
            os.environ["BTSE_R72_GENERATED_ONLY"]="0"
            try:
                with self.assertRaisesRegex(Refused,"GENERATED_GUARD"): gate(Path(tmp),"a"*40)
            finally:
                if old is None: os.environ.pop("BTSE_R72_GENERATED_ONLY",None)
                else: os.environ["BTSE_R72_GENERATED_ONLY"]=old
            with self.assertRaisesRegex(Refused,"SOURCE_ID_REFUSED"): gate(Path(tmp),"bad")

if __name__=="__main__":
    unittest.main(verbosity=2)
