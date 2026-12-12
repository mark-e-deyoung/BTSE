"""R68 explicit signed fixture successor, reusing original R26 journal and R65 real peers."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

from rdte.r65.test_full_transfer import fixture_files, manifest as build_manifest, run_loopback

CONTROL = os.getenv("BTSE_R68_CONTROL", "")
RECOVER = os.getenv("BTSE_R68_RECOVERY", "")
SIGNER = os.getenv("BTSE_R68_SIGNER", "")
REQUIRED = {"BTSE_R68_SYNTHETIC_RECOVERY":"1","BTSE_R66_GENERATED_ONLY":"1"}


class SignedSuccessorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if any(os.getenv(k)!=v for k,v in REQUIRED.items()):
            raise RuntimeError("Only generated-only R68 environment is permitted")
        for path,filename in ((CONTROL,"btse-r66-control"),(RECOVER,"btse-r68-recovery"),(SIGNER,"btse-r68-signfixture")):
            if not Path(path).is_absolute() or Path(path).name!=filename or not Path(path).is_file():
                raise RuntimeError("R68 exact fixture executable missing: "+filename)

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="btse-r68-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.state=self.root/"state";self.state.mkdir()
        self.oldwork=self.root/"original-work";self.oldwork.mkdir()
        self.manifest=self.root/"generated-manifest.json"
        self.files=fixture_files()
        self.meta,self.full_bytes,_=build_manifest(self.files)
        self.manifest.write_text(json.dumps(self.meta,sort_keys=True)+"\n")
        self.prior="btse-original"
        self.epoch=1

    def go(self,op,request=None,stage=None,success=True,attempt=0):
        cmd=[CONTROL,"--op",op,"--state-dir",str(self.state),
             "--manifest",str(self.manifest),"--request",request or self.prior,
             "--epoch",str(self.epoch),"--attempt",str(attempt),
             "--stage",str(stage or (self.oldwork/"staging"))]
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=10)
        if not success:
            self.assertNotEqual(p.returncode,0,op+": unsafe success")
            self.assertFalse(p.stdout.strip())
            return None
        self.assertEqual(p.returncode,0,op+": "+p.stderr[:320])
        return json.loads(p.stdout)

    def prepare_unknown(self):
        self.assertEqual(self.go("prepare")["state"],"QUEUED")
        self.assertEqual(self.go("claim")["attempt"],1)
        self.assertEqual(self.go("recover-exclusive")["state"],"UNKNOWN")

    def sign(self, *, pieces=1, total=129, attempt=1, expires=None):
        stage=self.oldwork/"staging"
        witness={
            "schema":"btse-r68-owned-retirement/v1",
            "classification":"HOSTED_GENERATED_ONLY",
            "child_sigkill":True,
            "pieces_observed":pieces,
            "total_pieces":total,
            "stage_absent":not stage.exists()
        }
        witness_path=self.root/"retirement.json"
        # Go canonical struct order, not a purported independent trust anchor.
        witness_path.write_bytes(json.dumps(witness,separators=(",",":")).encode())
        successor=f"{self.prior}-r{attempt}"
        decision={
            "schema":"btse-r68-synthetic-successor/v1",
            "classification":"HOSTED_GENERATED_ONLY",
            "action":"NEW_REQUEST_NOT_REQUEUE",
            "prior_request":self.prior,
            "successor_request":successor,
            "prior_attempt":attempt,
            "epoch":self.epoch,
            "manifest_sha256":hashlib.sha256(self.manifest.read_bytes()).hexdigest(),
            "retirement_sha256":hashlib.sha256(witness_path.read_bytes()).hexdigest(),
            "expires_unix":int(time.time()+120) if expires is None else expires
        }
        decision_path=self.root/"decision.json"
        decision_path.write_bytes(json.dumps(decision,separators=(",",":")).encode())
        public=self.root/"public-key.hex"
        signature=self.root/"signature.hex"
        signer=subprocess.run([SIGNER,str(decision_path),str(public),str(signature)],
                              capture_output=True,text=True,timeout=10)
        self.assertEqual(signer.returncode,0,signer.stderr)
        return decision_path,signature,public,witness_path,decision

    def recover(self,proof,*,stage=None,success=True):
        dec,sig,pub,wit,decision=proof
        cmd=[RECOVER,"--control",CONTROL,"--state-dir",str(self.state),
             "--manifest",str(self.manifest),"--prior-stage",str(stage or (self.oldwork/"staging")),
             "--prior-request",self.prior,"--prior-attempt",str(decision["prior_attempt"]),
             "--epoch",str(self.epoch),"--decision",str(dec),
             "--signature",str(sig),"--public-key",str(pub),
             "--retirement",str(wit)]
        p=subprocess.run(cmd,capture_output=True,text=True,timeout=12)
        if not success:
            self.assertNotEqual(p.returncode,0,"unexpected recovery success: "+p.stdout)
            self.assertFalse(p.stdout.strip())
            self.assertIn("R68_UNAUTHORIZED_OR_AMBIGUOUS",p.stderr)
            return None
        self.assertEqual(p.returncode,0,p.stderr)
        val=json.loads(p.stdout)
        self.assertEqual(val["classification"],"SIGNED_GENERATED_FIXTURE_NEW_TASK_NOT_NATIVE")
        self.assertFalse(any(val[k] for k in (
            "successor_claimed","hlib_grant_verified","native_admission",
            "autonomous_retry","production_ready")))
        return val

    def test_real_partial_worker_killed_then_explicit_successor_real_full_transfer(self):
        self.assertEqual(self.go("prepare")["state"],"QUEUED")
        self.assertEqual(self.go("claim")["attempt"],1)
        marker=self.root/"owned-real-piece.json"
        proc=subprocess.Popen(["/usr/bin/python3","-m","rdte.r66.crash_worker",
                               "--root",str(self.oldwork),"--marker",str(marker)],
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            end=time.monotonic()+25
            while not marker.is_file() and time.monotonic()<end:
                if proc.poll() is not None:
                    _,err=proc.communicate(timeout=2)
                    self.fail("worker exited before actual partial data: "+err[-900:])
                time.sleep(.04)
            self.assertTrue(marker.is_file(),"actual libtorrent peer did not transfer pieces")
            real=json.loads(marker.read_text())
            self.assertTrue(0<real["seen_pieces"]<real["total_pieces"])
            proc.kill();proc.communicate(timeout=4)
            self.assertEqual(proc.returncode,-9)
        finally:
            if proc.poll() is None:
                proc.kill();proc.communicate(timeout=4)
        self.assertEqual(self.go("recover-exclusive")["state"],"UNKNOWN")
        self.go("claim",success=False)
        self.go("finish",success=False,attempt=1)
        self.assertFalse((self.oldwork/"staging").exists())
        proof=self.sign(pieces=real["seen_pieces"],total=real["total_pieces"])
        successor=f"{self.prior}-r1"
        self.go("status",request=successor,success=False)
        approved=self.recover(proof)
        self.assertEqual(approved["prior_state"],"UNKNOWN")
        self.assertEqual(approved["prior_attempt"],1)
        self.assertEqual(approved["successor_state"],"QUEUED")
        self.assertEqual(approved["successor_request"],successor)
        self.assertEqual(self.go("status")["state"],"UNKNOWN")
        claimed=self.go("claim",request=successor)
        self.assertEqual(claimed["attempt"],1)
        newwork=self.root/"new-owned-attempt";newwork.mkdir()
        downloaded=run_loopback(newwork,self.files)
        self.assertTrue(downloaded["local_peer_transfer_witnessed_from_both_sessions"])
        self.assertEqual(downloaded["verified_bytes"],len(self.full_bytes))
        finished=self.go("finish",request=successor,
                         stage=newwork/"staging",attempt=1)
        self.assertEqual(finished["state"],"VERIFIED")
        self.assertEqual(finished["digest"],hashlib.sha256(self.full_bytes).hexdigest())
        self.assertEqual(self.go("status",request=successor)["state"],"VERIFIED")
        self.assertEqual(self.go("status")["state"],"UNKNOWN")
        self.recover(proof,success=False) # a consumed successor never reauthorized
        evidence=os.getenv("BTSE_R68_EVIDENCE_DIR")
        if evidence:
            dst=Path(evidence);dst.mkdir(exist_ok=True,parents=True)
            data={
                "schema":"btse-r68-owned-recovery-qualification/v1",
                "classification":"SIGNED_SYNTHETIC_SUCCESSOR_REAL_LOOPBACK_NOT_NATIVE",
                "previous_request_state":"UNKNOWN","previous_attempt":1,
                "partial_pieces_before_sigkill":real["seen_pieces"],
                "total_pieces":real["total_pieces"],
                "separate_new_request":successor,
                "new_request_state":"VERIFIED",
                "new_attempt":1,
                "full_transfer_bytes":len(self.full_bytes),
                "staged_sha256":finished["digest"],
                "decision_sha256":approved["decision_sha256"],
                "retirement_sha256":approved["retirement_sha256"],
                "worker_retired_before_successor":True,
                "old_task_requeued":False,"automatic_retry":False,
                "hlib_grant_verified":False,"native_truenas_executed":False,
                "production_ready":False
            }
            (dst/"explicit-recovery.json").write_text(json.dumps(data,sort_keys=True,indent=2)+"\n")

    def test_signature_tamper_and_unknown_before_recovery_refused(self):
        self.go("prepare")
        self.go("claim")
        proof=self.sign()
        self.recover(proof,success=False) # still running, not UNKNOWN
        self.assertEqual(self.go("recover-exclusive")["state"],"UNKNOWN")
        dec=proof[0]
        original=dec.read_bytes()
        dec.write_bytes(original.replace(b'NEW_REQUEST_NOT_REQUEUE',b'REQUEUE_OLD'))
        self.recover(proof,success=False)
        dec.write_bytes(original)
        self.assertEqual(self.recover(proof)["successor_state"],"QUEUED")
        self.go("status",request=f"{self.prior}-r1")
        self.assertEqual(self.go("status")["state"],"UNKNOWN")

    def test_expired_wrong_attempt_and_residue_refused(self):
        self.prepare_unknown()
        expired=self.sign(expires=int(time.time()-5))
        self.recover(expired,success=False)
        for name in ("retirement.json","signature.hex","public-key.hex","decision.json"):
            (self.root/name).unlink()
        wrong=self.sign(attempt=2)
        self.recover(wrong,success=False)
        for name in ("retirement.json","signature.hex","public-key.hex","decision.json"):
            (self.root/name).unlink()
        active=self.sign()
        stage=self.oldwork/"staging";stage.mkdir()
        self.recover(active,success=False)
        self.assertEqual(self.go("status")["state"],"UNKNOWN")

    def test_foreign_key_and_changed_retirement_witness_refused(self):
        self.prepare_unknown()
        proof=self.sign()
        foreign_key=self.root/"alternate-key.hex"
        foreign_key.write_text("0"*64)
        _,sig,_,ret,dec=proof
        self.recover((dec,sig,foreign_key,ret,proof[4]),success=False)
        witness=json.loads(ret.read_text())
        witness["pieces_observed"]=129
        ret.write_bytes(json.dumps(witness,separators=(",",":")).encode())
        self.recover(proof,success=False)
        self.assertEqual(self.go("status")["state"],"UNKNOWN")

if __name__=="__main__":
    unittest.main(verbosity=2)
