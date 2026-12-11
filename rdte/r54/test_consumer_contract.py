"""No appliance calls. Test only synthetic observations and the pinned planner."""
import copy
import importlib.util
import os
from pathlib import Path
import unittest
import consumer_contract as b

REF = "127.0.0.1:15431/btse-guest-fixture@sha256:" + "c"*64
TRANSPORT = dict(b.TRANSPORT, guest_ref=REF, manifest_digest=REF.split("@")[1])

class PlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(os.environ["FOUNDRY_ROOT"])
        spec = importlib.util.spec_from_file_location("foundry_lifecycle", root/"tools/foundry_lifecycle.py")
        cls.lifecycle = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.lifecycle)
        cls.registry = cls.lifecycle.target.load_registry(root/".foundry/truenas-target-tracks.json")
        row = next(r for r in cls.registry["targets"] if r["version"] == b.TARGET)
        cls.observed = {"system": {"version": "TrueNAS-"+b.TARGET},
            "capabilities": {"methods": row["profile_contract"]["required_public_methods"]},
            "app": {"present": False, "state": "ABSENT"},
            "ownership": {"state": "absent"},
            "operation": {"state": "stable", "completed_tokens": []}}

    def test_exact_target_policy_refuses_all_six(self):
        for op, token in (("MATERIALIZE", None), ("ENSURE_RUNNING", None),
                          ("ENSURE_STOPPED", None), ("REDEPLOY", "fixture-1"),
                          ("ENSURE_ABSENT", None), ("REINSTALL", "fixture-2")):
            with self.subTest(op=op):
                p = b.plan_only(self.lifecycle, self.registry, TRANSPORT, self.observed, op, token)
                self.assertEqual(p["classification"], "PREPARED_NOT_ADMITTED")
                self.assertFalse(p["native_apply_authorized"])
                self.assertEqual(p["generic_decision"]["action"], "BLOCKED")
                self.assertTrue(p["generic_decision"]["target"]["profile_contract_match"])

    def test_policy_override_refused(self):
        registry = copy.deepcopy(self.registry)
        next(r for r in registry["targets"] if r["version"] == b.TARGET)["apply_qualified"] = True
        with self.assertRaisesRegex(b.Refusal, "TARGET_POLICY_CHANGED"):
            b.plan_only(self.lifecycle, registry, TRANSPORT, self.observed, "MATERIALIZE")

    def test_profile_drift_refused(self):
        registry = copy.deepcopy(self.registry)
        next(r for r in registry["targets"] if r["version"] == b.TARGET)["profile_contract"]["profile_blob_sha"] = "0"*40
        with self.assertRaisesRegex(b.Refusal, "PROFILE_DRIFT"):
            b.plan_only(self.lifecycle, registry, TRANSPORT, self.observed, "MATERIALIZE")

    def test_wrong_target_refused(self):
        x = copy.deepcopy(self.observed)
        x["system"]["version"] = "25.04.2.6"
        with self.assertRaisesRegex(b.Refusal, "TARGET_MISMATCH"):
            b.plan_only(self.lifecycle, self.registry, TRANSPORT, x, "MATERIALIZE")

    def test_foreign_app_refused(self):
        x = copy.deepcopy(self.observed)
        x["app"] = {"present": True, "name": "other-app"}
        with self.assertRaisesRegex(b.Refusal, "FOREIGN_APP"):
            b.plan_only(self.lifecycle, self.registry, TRANSPORT, x, "MATERIALIZE")

    def test_ambiguous_prior_operation_refused(self):
        x = copy.deepcopy(self.observed)
        x["operation"]["state"] = "ambiguous"
        with self.assertRaisesRegex(b.Refusal, "AMBIGUOUS_OPERATION"):
            b.plan_only(self.lifecycle, self.registry, TRANSPORT, x, "MATERIALIZE")

    def test_missing_capability_still_blocked(self):
        x = copy.deepcopy(self.observed)
        x["capabilities"]["methods"].remove("app.create")
        p = b.plan_only(self.lifecycle, self.registry, TRANSPORT, x, "MATERIALIZE")
        self.assertFalse(p["generic_decision"]["target"]["profile_contract_match"])

class ContractTests(unittest.TestCase):
    def setUp(self):
        self.prepared = b.prepare(TRANSPORT)
        self.observed = {
            "classification": "SYNTHETIC_MODEL_NOT_NATIVE",
            "source_sha": b.SOURCE, "target_version": b.TARGET, "image_config_id": b.IMAGE,
            "compose": copy.deepcopy(self.prepared["compose"]), "dataset": b.DATASET,
            "owner": b.OWNER, "dataset_uid": 10001, "dataset_gid": 10001, "dataset_mode": "0700",
            "health_production_ready": False, "health_acquisition_api": False,
            "states": ["QUEUED","QUEUED","QUEUED","QUEUED","CANCELLED","CANCELLED"],
            "invalid_credential_status": 401,
            "recovery_phases": [
                {"phase": phase, "abrupt_exit": 137, "stale_refusal_exit": 79,
                 "stopped_owned_workload": True, "socket_identity_unchanged": True,
                 "journal_hashes": [v*64]*3} for phase,v in (("queued","a"),("cancelled","b"))
            ],
            "final_inventory": {k: 0 for k in ("app","dataset","socket","workload","network")},
        }

    def test_control_networkless_nonroot_single_mount(self):
        s = self.prepared["compose"]["services"][b.APP]
        self.assertEqual(s["network_mode"], "none")
        self.assertEqual(s["user"], "10001:10001")
        self.assertTrue(s["read_only"])
        self.assertEqual(s["cap_drop"], ["ALL"])
        self.assertEqual(s["volumes"], [{"type":"bind","source":"/mnt/"+b.DATASET,
                                        "target":"/state","read_only":False}])
        self.assertNotIn("ports", s)
        self.assertNotIn("privileged", s)
        self.assertFalse(self.prepared["native_apply_authorized"])

    def test_transport_refusals(self):
        for k,v in (("classification","NATIVE"), ("source_sha","0"*40),
                    ("archive_sha256","0"*64), ("zip_sha256","0"*64),
                    ("manifest_config_id","sha256:"+"0"*64),
                    ("guest_ref","example.invalid/btse:latest"),
                    ("manifest_digest","sha256:"+"0"*64),
                    ("target_version","25.04.2.6"), ("external_publication",True),
                    ("generated_only",1), ("native_executed",True), ("native_apply_authorized",True)):
            with self.subTest(k=k), self.assertRaises(b.Refusal):
                b.prepare(dict(TRANSPORT, **{k:v}))
        with self.assertRaises(b.Refusal):
            b.prepare(dict(TRANSPORT, extra="unexpected"))

    def test_model_only_positive(self):
        r = b.check_normalized_observation(TRANSPORT, self.observed)
        self.assertEqual(r["classification"],"SYNTHETIC_OBSERVATION_CONTRACT_MATCH")
        self.assertFalse(r["native_executed"])
        self.assertFalse(r["native_apply_authorized"])

    def test_observation_refusals(self):
        for k,v in (("classification","NATIVE"), ("image_config_id","sha256:"+"0"*64),
                    ("owner","foreign"), ("dataset_uid",0), ("dataset_gid",0),
                    ("dataset_mode","0777"), ("health_acquisition_api",True),
                    ("health_production_ready",True), ("invalid_credential_status",200),
                    ("states",["QUEUED","CANCELLED"]), ("recovery_phases",[])):
            with self.subTest(k=k), self.assertRaises(b.Refusal):
                b.check_normalized_observation(TRANSPORT, dict(self.observed, **{k:v}))

    def test_recovery_refusals(self):
        for k,v in (("abrupt_exit",0),("stale_refusal_exit",0),
                    ("stopped_owned_workload",False),("socket_identity_unchanged",False),
                    ("journal_hashes",["a"*64,"b"*64,"a"*64])):
            x = copy.deepcopy(self.observed)
            x["recovery_phases"][0][k] = v
            with self.subTest(k=k), self.assertRaises(b.Refusal):
                b.check_normalized_observation(TRANSPORT,x)

    def test_each_residue_or_missing_count_refused(self):
        for k in self.observed["final_inventory"]:
            for val in (1,False,None):
                x = copy.deepcopy(self.observed)
                if val is None:
                    del x["final_inventory"][k]
                else:
                    x["final_inventory"][k] = val
                with self.subTest(k=k,val=val), self.assertRaises(b.Refusal):
                    b.check_normalized_observation(TRANSPORT,x)

    def test_network_and_mount_drift_refused(self):
        for k,v in (("network_mode","host"),("user","0:0"),("read_only",False),
                    ("volumes",[]),("privileged",True),("ports",["8000:8000"])):
            x = copy.deepcopy(self.observed)
            x["compose"]["services"][b.APP][k] = v
            with self.subTest(k=k), self.assertRaises(b.Refusal):
                b.check_normalized_observation(TRANSPORT,x)

if __name__ == "__main__":
    unittest.main()
