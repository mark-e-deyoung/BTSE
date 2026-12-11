"""Fixed public fixture replay and negative tests of diagnostic projections."""
import argparse
import copy
from html.parser import HTMLParser
import json
from pathlib import Path
import tempfile
import unittest
import diagnostics as d

INPUTS=None

class Rows(HTMLParser):
    def __init__(self):
        super().__init__()
        self.body=False
        self.cell=False
        self.current=[]
        self.rows=[]
    def handle_starttag(self,tag,attrs):
        if tag=="tbody":self.body=True
        if self.body and tag=="tr":self.current=[]
        if self.body and tag in ("td","th"):
            self.cell=True
            self.current.append("")
    def handle_data(self,data):
        if self.cell:self.current[-1]+=data
    def handle_endtag(self,tag):
        if tag in ("td","th"):self.cell=False
        if self.body and tag=="tr":self.rows.append(self.current)
        if tag=="tbody":self.body=False

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.host,he=d.load_exact("kernel",INPUTS[0])
        cls.reg,re=d.load_exact("regression",INPUTS[1])
        if he or re:raise AssertionError((he,re))
    def row(self,out,sensor):
        return next(x for x in out["rows"] if x["sensor"]==sensor)
    def test_exact_historical_evidence(self):
        r=d.report(*INPUTS)
        self.assertEqual(r["classification"],"RECORDED_EVIDENCE_CONSISTENT_NOT_ADMITTED")
        self.assertTrue(all(x["exact_bytes_verified"] for x in r["artifact_references"].values()))
        self.assertEqual(len([x for x in r["rows"] if x["scope"]=="HOSTED" and x["state"]==d.CONSISTENT]),7)
        self.assertEqual(len(r["required_followup"]),6)
        self.assertEqual(len(r["optional_diagnostics"]),3)
        for key in ("native_executed","provider_admitted","production_ready","apply_authorized",
                    "automatic_actions_allowed","capture_provenance_authenticated"):
            self.assertIs(r[key],False)
    def test_missing_receipt_is_not_product_failure(self):
        r=d.report(None,INPUTS[1])
        self.assertEqual(r["classification"],"INCOMPLETE_RECORDED_EVIDENCE")
        self.assertEqual(self.row(r,"TRANSPORT")["state"],d.UNKNOWN)
        self.assertIn("TRANSPORT",r["required_followup"])
        self.assertNotIn("CONTRACT_REGRESSION",r["required_followup"])
        self.assertFalse(r["apply_authorized"])
    def test_corrupted_archive_refused(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/"changed.zip"
            p.write_bytes(INPUTS[0].read_bytes()+b"x")
            r=d.report(p,INPUTS[1])
            self.assertEqual(r["classification"],"REVIEW_RECORDED_EVIDENCE")
            self.assertEqual(self.row(r,"TRANSPORT")["state"],d.CONFLICT)
            self.assertFalse(r["artifact_references"]["kernel"]["exact_bytes_verified"])
    def test_missing_regression_is_required(self):
        r=d.report(INPUTS[0],None)
        self.assertEqual(self.row(r,"CONTRACT_REGRESSION")["state"],d.UNKNOWN)
        self.assertIn("CONTRACT_REGRESSION",r["required_followup"])
        self.assertFalse(r["automatic_actions_allowed"])
    def test_semantic_negative_controls(self):
        for file,key,value,sensor in (
            ("binding.json","image_id","foreign","TRANSPORT"),
            ("prepare.json","implicit_acquisition",True,"TASK_LIFECYCLE"),
            ("refused.json","retry_automatically",True,"TASK_LIFECYCLE"),
            ("runtime.json","read_only_root",False,"DAEMON_CONFIGURATION"),
            ("runtime.json","memory_bytes",True,"DAEMON_CONFIGURATION"),
            ("kernel.json","identity_stable",False,"KERNEL_CORRELATION"),
            ("kernel.json","native_executed",True,"KERNEL_CORRELATION"),
            ("kernel.json","namespace_separate",{"mnt":True,"net":False,"pid":True},"KERNEL_CORRELATION"),
            ("retirement.json","state_absent",False,"FIXTURE_RETIREMENT"),
            ("retirement.json","image_absent",1,"FIXTURE_RETIREMENT"),
        ):
            with self.subTest(file=file,key=key):
                h=dict(self.host)
                data=d.decode(h[file]);data[key]=value
                h[file]=json.dumps(data).encode()
                r=d.evaluate(h,self.reg)
                self.assertEqual(self.row(r,sensor)["state"],d.CONFLICT)
                self.assertIn(sensor,r["required_followup"])
                self.assertFalse(r["apply_authorized"])
    def test_recovery_journal_conflict(self):
        h=dict(self.host)
        h["journal-after-refusal-queued.txt"]=b"a"*64+b"  fixture/tasks.json\n"
        r=d.evaluate(h,self.reg)
        self.assertEqual(self.row(r,"RECOVERY_JOURNAL")["state"],d.CONFLICT)
    def test_bad_json_rejected(self):
        for raw in (b'{"x":1,"x":2}',b'{"x":NaN}'):
            with self.assertRaises(ValueError):d.decode(raw)
        h=dict(self.host);h["kernel.json"]=b'{"image_id":"x","image_id":"y"}'
        self.assertEqual(self.row(d.evaluate(h,self.reg),"KERNEL_CORRELATION")["state"],d.CONFLICT)
    def test_mandatory_vs_optional(self):
        r=d.evaluate(self.host,self.reg)
        req=set(r["required_followup"]);opt=set(r["optional_diagnostics"])
        self.assertFalse(req&opt)
        self.assertIn("NATIVE_PROVIDER_ADMISSION",req)
        self.assertIn("BROWSER_UI_PARITY",opt)
        self.assertTrue(all(x["state"]==d.UNKNOWN for x in r["rows"] if x["scope"]=="NATIVE"))
    def test_static_projection_parity(self):
        # Parse emitted HTML as a static document; no browser/runtime claim.
        for r in (d.evaluate(self.host,self.reg),d.evaluate(None,None)):
            for lang in d.LABELS:
                with self.subTest(lang=lang,classification=r["classification"]):
                    parser=Rows();parser.feed(d.web_view(r,lang))
                    terminal_rows=[x.split("\t") for x in d.terminal(r,lang).splitlines()[2:]]
                    self.assertEqual(parser.rows,terminal_rows)
                    self.assertEqual([x[:4] for x in parser.rows],
                        [[x["sensor"],x["state"],x["reason"],x["scope"]] for x in r["rows"]])
                    self.assertNotIn("<script",d.web_view(r,lang))
    def test_determinism(self):
        self.assertEqual(d.report(*INPUTS),d.report(*INPUTS))
        self.assertEqual(d.terminal(d.evaluate(None,None),"en"),d.terminal(d.evaluate(None,None),"en"))

if __name__=="__main__":
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("--kernel",type=Path,required=True)
    a.add_argument("--regression",type=Path,required=True)
    x=a.parse_args();INPUTS=(x.kernel,x.regression)
    r=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    raise SystemExit(0 if r.wasSuccessful() else 1)
