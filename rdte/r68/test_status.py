"""R68 read-only operational status from actual Go R26 and protected Foundry custody."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

from rdte.r67.functional_trace import identities, upstream
from rdte.r68.status import Refused, render, snapshot

CONTROL=os.getenv("BTSE_R68_STATUS_CONTROL","")
FOUNDRY=os.getenv("BTSE_R68_STATUS_FOUNDRY","")


class StatusViewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not CONTROL or not FOUNDRY or os.getenv("BTSE_R68_STATUS_VIEW")!="1" or os.getenv("BTSE_R66_GENERATED_ONLY")!="1":
            raise RuntimeError("Only exact generated status test supported")
        cls.ev,cls.tr,cls.jo=upstream(Path(FOUNDRY))

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="btse-r68-readonly-")
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.state=self.root/"state";self.state.mkdir()
        self.stage=self.root/"unused-stage"
        self.manifest=self.root/"manifest.json"
        payload=b"A"*4096+b"B"*4096
        m={
            "schema":"btse-r65-generated-manifest/v1",
            "info_sha1":"a"*40,
            "info_sha256":"b"*64,
            "piece_length":4096,
            "piece_sha1":[hashlib.sha1(payload[i:i+4096]).hexdigest()
                          for i in (0,4096)],
            "total_bytes":8192,
            "files":[{"name":"fixture.bin","bytes":8192,
                      "sha256":hashlib.sha256(payload).hexdigest()}],
            "generated_only":True
        }
        self.manifest.write_text(json.dumps(m,sort_keys=True)+"\n")
        self.work="status-case"
        self.attempt_label="first"
        self.request="task-status"
        self.rows=identities(self.work,self.attempt_label,self.ev)
        self.go("prepare")
        self.go("claim")
        self.go("recover-exclusive")
        self.journal=self.root/"events.jsonl"
        with self.jo.Journal.create(self.journal,self.rows,max_events=64,max_records=128) as journal:
            def writer(i):
                def sink(line):
                    result=journal.ingest(line.encode(),time.monotonic_ns(),delivery="live")
                    self.assertEqual(result["disposition"],"ACCEPTED")
                return self.ev.Emitter(self.rows[i],{},sink)
            a=writer(0)
            a.event("started","admission")
            a.event("admission","admission",outcome="accepted")
            a.event("terminal","dispatch",outcome="completed")
            worker=writer(2)
            worker.event("started","runtime_realization")
            worker.heartbeat("runtime_realization")
            worker.event("terminal","reconciliation",outcome="unknown",code="effect_unknown")
            self.anchor=journal.cursor()
        self.anchorpath=self.root/"external-anchor.json"
        self.anchorpath.write_text(json.dumps(self.anchor,sort_keys=True)+"\n")

    def go(self,op):
        p=subprocess.run([CONTROL,"--op",op,"--state-dir",str(self.state),
             "--manifest",str(self.manifest),"--request",self.request,
             "--epoch","1","--stage",str(self.stage)],
             capture_output=True,text=True,timeout=10)
        self.assertEqual(p.returncode,0,op+": "+p.stderr)
        return json.loads(p.stdout)

    def view(self,**changes):
        kwargs=dict(binary=Path(CONTROL),state=self.state,manifest=self.manifest,
                    stage=self.stage,journal=self.journal,anchor_file=self.anchorpath,
                    foundry=Path(FOUNDRY),work=self.work,attempt_label=self.attempt_label,
                    request=self.request,epoch=1)
        kwargs.update(changes)
        return snapshot(**kwargs)

    def test_synthetic_unknown_stays_unknown_and_custody_is_historical(self):
        task_before=(self.state/"tasks.json").read_bytes()
        journal_before=self.journal.read_bytes()
        result=self.view()
        self.assertEqual(result["task_state"],"UNKNOWN")
        self.assertEqual(result["task_attempt"],1)
        self.assertEqual(result["last_retained_arrival"],6)
        self.assertEqual(result["history_view"],"HISTORICAL_ONLY")
        self.assertEqual(result["history_entries"],6)
        self.assertEqual(result["spans"][2]["reported_outcome"],"unknown")
        self.assertNotEqual(result["spans"][2]["heartbeat_freshness"],"RECENT")
        self.assertFalse(any(result[k] for k in ("native_admission","hlib_grant_proven",
                                                "gateway_egress_proven","native_effect_verified",
                                                "retry_authorized","production_ready")))
        self.assertEqual((self.state/"tasks.json").read_bytes(),task_before)
        self.assertEqual(self.journal.read_bytes(),journal_before)
        self.assertEqual(self.view(),result)
        text=render(result,"text")
        self.assertIn("Task state: UNKNOWN",text)
        self.assertIn("Native admission: NOT PROVEN",text)
        self.assertEqual(json.loads(render(result,"json")),result)
        evidence=os.getenv("BTSE_R68_STATUS_EVIDENCE_DIR")
        if evidence:
            dst=Path(evidence);dst.mkdir(exist_ok=True,parents=True)
            (dst/"view.json").write_text(render(result,"json"))
            (dst/"view.txt").write_text(text)
            (dst/"anchor.json").write_text(json.dumps(self.anchor,sort_keys=True,indent=2)+"\n")

    def test_wrong_anchor_and_stale_work_context_refused(self):
        doc=json.loads(self.anchorpath.read_text())
        doc["tail_sha256"]="f"*64
        self.anchorpath.write_text(json.dumps(doc))
        with self.assertRaises(Exception):
            self.view()
        self.anchorpath.write_text(json.dumps(self.anchor))
        with self.assertRaises(Exception):
            self.view(work="other-work")
        self.assertEqual(self.view()["task_state"],"UNKNOWN")

    def test_tampered_original_journal_refused_without_status_promotion(self):
        original=self.journal.read_bytes()
        self.journal.write_bytes(original[:len(original)//2]+b"z"+original[len(original)//2+1:])
        with self.assertRaises(Exception):
            self.view()
        self.assertEqual(self.go("status")["state"],"UNKNOWN")

    def test_changed_manifest_authz_refused(self):
        bad=self.root/"bad-manifest.json"
        doc=json.loads(self.manifest.read_text())
        doc["info_sha1"]="c"*40
        bad.write_text(json.dumps(doc,sort_keys=True)+"\n")
        with self.assertRaisesRegex(Refused,"R26_STATUS_REFUSED"):
            self.view(manifest=bad)

    def test_false_authorized_request_and_symlinked_archive_refused(self):
        with self.assertRaisesRegex(Refused,"R26_STATUS_REFUSED"):
            self.view(request="foreign-task")
        alias=self.root/"alias.jsonl"
        alias.symlink_to(self.journal)
        with self.assertRaisesRegex(Refused,"SOURCE_NOT_REGULAR"):
            self.view(journal=alias)


if __name__=="__main__":
    unittest.main(verbosity=2)
