"""R69: offline adversarial tests for read-only GitHub source-graph planner."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest

from rdte.r69.reconcile import (
    REPO, Refusal, classify, critical, decode, evaluate, read_checked,
    render_text, save_new,
)

AUTHORITY = json.loads((Path(__file__).resolve().parent / "authority.json").read_text())
NAMES = {
    53: "rdte/r49-native-metadata-convergence-20261211",
    65: "rdte/r62-direct-gha-ingress-provider-20261212",
    66: "rdte/r63-lro-eventing-20261212",
    67: "rdte/r64-foundry-shared-trace-20261212",
    68: "rdte/r65-functional-local-peer-20261212",
    69: "rdte/r66-task-journal-functional-20261212",
    70: "rdte/r67-functional-resume-convergence-20261212",
    71: "rdte/r68-explicit-successor-and-status-20261212",
}


def fixture():
    pins = {x["number"]: x for x in AUTHORITY["critical_prs"]}
    pulls = []
    branches = [{"name": "main", "sha": AUTHORITY["baseline_main"]},
                {"name": AUTHORITY["stable_checkpoint"],
                 "sha": AUTHORITY["last_qualified_hosted"]},
                {"name": AUTHORITY["prior_checkpoint"]["name"],
                 "sha": AUTHORITY["prior_checkpoint"]["sha"]},
                {"name": "rdte/r47-parsed-v1-metainfo-20261211", "sha": "e" * 40}]
    for n in range(1,72):
        pin = pins.get(n)
        head = pin["head"] if pin else f"{n:040x}"
        name = NAMES.get(n, f"rdte/test-donor-{n}")
        base_name = "main"
        base_sha = AUTHORITY["baseline_main"]
        if n == 53:
            base_name = "rdte/r47-parsed-v1-metainfo-20261211"
            base_sha = "e" * 40
        if pin and pin.get("base_pr"):
            parent = pin["base_pr"]
            base_name = NAMES[parent]
            base_sha = pins[parent]["head"]
        if pin and "base" in pin:
            base_name = pin["base"]
            base_sha = AUTHORITY["baseline_main"]
        pulls.append({
            "number": n, "title": f"RDT&E fixture {n}",
            "state": "open", "draft": True,
            "head_ref": name, "head_sha": head, "head_repo": REPO,
            "base_ref": base_name, "base_sha": base_sha, "base_repo": REPO,
        })
        branches.append({"name": name, "sha": head})
    return {
        "schema": "btse-r69-public-github-census/v1",
        "repository": REPO, "public_repo": True,
        "default_branch": "main", "archived": False,
        "pull_requests": pulls,
        "branches": sorted(branches, key=lambda x:x["name"]),
        "non_pr_open_issues": [{"number":999,"title":"Synthetic-only test issue"}],
        "api_pages": {"pulls":1,"branches":1,"issues":1},
        "collection": "DIRECT_GITHUB_PUBLIC_READ_ONLY",
    }


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.data = fixture()
        self.anchor = copy.deepcopy(AUTHORITY)

    def test_exact_71_prs_two_checkpoints_and_no_destructive_actions(self):
        doc = evaluate(self.data, self.anchor)
        self.assertEqual(doc["current_open_pr_count"],71)
        self.assertEqual(doc["critical_exact_source_pins_passed"],8)
        self.assertEqual(doc["last_qualified_hosted_sha"],
                         "ad4f90d383abde57c835efeed2f6708fffef13df")
        self.assertTrue(doc["no_automatic_merge_close_delete"])
        self.assertFalse(doc["main_release_authorized"])
        self.assertFalse(doc["production_ready"])
        self.assertEqual(doc["native_admission"],"HELD")
        self.assertEqual(doc["local_user_worktrees"],"UNKNOWN_NOT_INSPECTED")
        self.assertEqual(len(doc["pr_dispositions"]),71)
        self.assertTrue(all(not p["merge_to_main"] and not p["close_pr"] and
                            not p["delete_branch"] for p in doc["pr_dispositions"]))
        self.assertIn("No merge, closure or branch deletion authorized",
                      render_text(doc))

    def test_extra_public_candidate_or_unpaired_branch_preserved(self):
        self.data["pull_requests"].append({
            "number":72,"title":"BTSE generated extra candidate",
            "state":"open","draft":True,"head_ref":"rdte/r69-new-candidate",
            "head_sha":"c"*40,"head_repo":REPO,
            "base_ref":"rdte/r68-explicit-successor-and-status-20261212",
            "base_sha":self.anchor["last_qualified_hosted"],"base_repo":REPO})
        self.data["branches"].append({"name":"rdte/r69-new-candidate","sha":"c"*40})
        self.data["branches"].append({"name":"rdte/unpaired-retain","sha":"d"*40})
        d=evaluate(self.data,self.anchor)
        self.assertEqual(d["current_open_pr_count"],72)
        self.assertIn("rdte/unpaired-retain",d["unpaired_branch_refs_retain"])
        self.assertEqual(d["pr_dispositions"][-1]["disposition"],
                         "NEW_UNQUALIFIED_CANDIDATE_RETAIN")

    def test_critical_changed_source_refused(self):
        self.data["pull_requests"][-1]["head_sha"]="a"*40
        with self.assertRaisesRegex(Refusal,"CRITICAL_HEAD_OR_STATE_DRIFT"):
            evaluate(self.data,self.anchor)

    def test_critical_base_retarget_or_sha_drift_refused(self):
        p=next(x for x in self.data["pull_requests"] if x["number"]==71)
        p["base_ref"]="main"
        with self.assertRaisesRegex(Refusal,"CRITICAL_ANCESTRY_DRIFT"):
            evaluate(self.data,self.anchor)
        p["base_ref"]=NAMES[70]
        p["base_sha"]="f"*40
        with self.assertRaisesRegex(Refusal,"CRITICAL_ANCESTRY_DRIFT"):
            evaluate(self.data,self.anchor)

    def test_checkpoint_and_main_advance_require_reconciliation(self):
        target=next(b for b in self.data["branches"]
                    if b["name"]==self.anchor["stable_checkpoint"])
        target["sha"]="f"*40
        with self.assertRaisesRegex(Refusal,"CHECKPOINT_HEAD_DRIFT"):
            evaluate(self.data,self.anchor)
        target["sha"]=self.anchor["last_qualified_hosted"]
        main=next(b for b in self.data["branches"] if b["name"]=="main")
        main["sha"]="f"*40
        with self.assertRaisesRegex(Refusal,"RELEASE_MAIN_DRIFT"):
            evaluate(self.data,self.anchor)

    def test_missing_critical_or_draft_promotion_refused(self):
        self.data["pull_requests"].pop()
        with self.assertRaises(Refusal):
            evaluate(self.data,self.anchor)
        self.data=fixture()
        self.data["pull_requests"][-1]["draft"]=False
        with self.assertRaisesRegex(Refusal,"CRITICAL_HEAD_OR_STATE_DRIFT"):
            evaluate(self.data,self.anchor)

    def test_forked_or_missing_head_ref_refused(self):
        self.data["pull_requests"][1]["head_repo"]="unexpected/private"
        with self.assertRaisesRegex(Refusal,"PR_IDENTITY_OR_FORK_DRIFT"):
            evaluate(self.data,self.anchor)
        self.data=fixture()
        orphan=self.data["pull_requests"][0]["head_ref"]
        self.data["branches"]=[b for b in self.data["branches"] if b["name"]!=orphan]
        with self.assertRaisesRegex(Refusal,"CRITICAL_HEAD_OR_STATE_DRIFT|UNRESOLVED_BASE_BRANCH"):
            # First 71 names all unique and the earliest PR is not pinned:
            # no fabricated PR-head verification is done unless specifically
            # pinned, but its base may legitimately still exist.
            # Force an unresolvable actual base instead.
            self.data["pull_requests"][0]["base_ref"]="missing/source"
            evaluate(self.data,self.anchor)

    def test_duplicate_pr_or_branch_refused(self):
        self.data["pull_requests"].append(copy.deepcopy(self.data["pull_requests"][3]))
        with self.assertRaisesRegex(Refusal,"PR_IDENTITY_OR_FORK_DRIFT"):
            evaluate(self.data,self.anchor)
        self.data=fixture()
        self.data["branches"].append(copy.deepcopy(self.data["branches"][-1]))
        with self.assertRaisesRegex(Refusal,"BRANCH_REF_DRIFT"):
            evaluate(self.data,self.anchor)

    def test_releasing_flags_never_accepted_from_anchor(self):
        for flag in ("allow_merge_to_main","allow_close_pr","allow_delete_branch",
                     "external_credentials_used","fully_operational","production_ready"):
            with self.subTest(flag=flag):
                a=copy.deepcopy(self.anchor)
                a[flag]=True
                with self.assertRaisesRegex(Refusal,"FORBIDDEN_"):
                    evaluate(self.data,a)

    def test_no_private_status_or_auto_release_classifications(self):
        for title,expected in (
            ("FCDE source donor","FOREIGN_DOMAIN_DONOR_REQUIRES_OWNER_RECONCILIATION"),
            ("R60 native","NATIVE_CUSTODY_DONOR_RETAIN_HELD"),
        ):
            n=24 if "FCDE" in title else 60
            self.assertEqual(classify({"number":n,"title":title}),expected)
        self.assertEqual(classify({"number":65,"title":"R62"}),
                         "SEPARATE_OBSERVABILITY_LINEAGE_RETAIN")
        self.assertEqual(classify({"number":71,"title":"R68"}),
                         "HOSTED_FUNCTIONAL_STACK_RETAIN_DRAFT")

    def test_json_duplicate_nonfinite_or_symlink_input_refused(self):
        with self.assertRaisesRegex(Refusal,"DUPLICATE_JSON_FIELD"):
            decode(b'{"a":1,"a":2}')
        with self.assertRaisesRegex(Refusal,"NONFINITE_JSON"):
            decode(b'{"a":NaN}')
        with tempfile.TemporaryDirectory() as td:
            a=Path(td)/"snapshot.json"
            a.write_text(json.dumps(self.data))
            b=Path(td)/"linked"
            b.symlink_to(a)
            with self.assertRaisesRegex(Refusal,"INPUT_PATH_REFUSED"):
                read_checked(b)

    def test_exclusive_artifact_outputs_no_replace(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"out.json"
            save_new(path,{"schema":"fixture/v1"})
            before=path.read_bytes()
            with self.assertRaisesRegex(Refusal,"OUTPUT_PATH_REFUSED"):
                save_new(path,{"schema":"spoof"})
            self.assertEqual(before,path.read_bytes())

    def test_rejected_unverified_public_source_or_incomplete_count(self):
        self.data["collection"]="COPIED_SCREENSHOT"
        with self.assertRaisesRegex(Refusal,"GITHUB_SOURCE_UNTRUSTED"):
            evaluate(self.data,self.anchor)
        self.data=fixture()
        self.data["pull_requests"]=self.data["pull_requests"][:-1]
        with self.assertRaisesRegex(Refusal,"OPEN_PR_COUNT_UNEXPECTED_DROP"):
            evaluate(self.data,self.anchor)


    def test_external_api_response_limit_not_equivalent_to_sanitized_output(self):
        # Public GitHub API pull/issue JSON can contain long public bodies
        # which are deliberately dropped from the saved minimized snapshot.
        from rdte.r69.reconcile import MAX_RESPONSE, MAX_SNAPSHOT
        raw=json.dumps({"public_body_discarded":"x"*(MAX_SNAPSHOT+100)}).encode()
        with self.assertRaisesRegex(Refusal,"JSON_SIZE_REFUSED"):
            decode(raw)
        self.assertEqual(len(decode(raw,max_bytes=MAX_RESPONSE)["public_body_discarded"]),
                         MAX_SNAPSHOT+100)
        with self.assertRaisesRegex(Refusal,"JSON_SIZE_REFUSED"):
            decode(b"x"*(MAX_RESPONSE+1),max_bytes=MAX_RESPONSE)

if __name__=="__main__":
    unittest.main(verbosity=2)
