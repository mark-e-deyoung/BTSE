#!/usr/bin/env python3
"""Public, generated-only negative tests for the BTSE held admission preflight."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))
import provider_source_gate as gate

ROOT = None


class GateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if ROOT is None:
            raise RuntimeError("exact public upstream checkout required")
        cls.registry = gate.decode(gate.read_pinned(ROOT, "config/truenas-capsule-providers.json"))
        cls.targets = gate.decode(gate.read_pinned(ROOT, "config/truenas-rdte-targets.json"))
        cls.executor_raw = gate.read_pinned(ROOT, "scripts/truenas_existing_probe_capsule_executor.py")
        cls.executors = gate.executor_ids(cls.executor_raw)

    @staticmethod
    def synthetic_btse_row():
        # Generated only: a plausible registry shape is never native admission.
        return {"id": gate.PROVIDER, "kind": "foundry-product", "product": "btse",
                "existing_selector": "btse",
                "probe": "scripts/truenas_middleware_btse_t6_probe.py",
                "control_artifact": "btse-t6-control"}

    def state(self, report, name):
        return next(x for x in report["rows"] if x["gate"] == name)

    def test_exact_pins_from_public_upstream(self):
        for name, blob in gate.PINS.items():
            self.assertEqual(gate.git_blob(gate.read_pinned(ROOT, name)), blob)
        self.assertEqual(gate.UPSTREAM_COMMIT, "b82f998abb2596e99b2ab5f8cdca22d53ec84c3f")

    def test_current_six_providers_and_no_btse(self):
        registered = gate.registered_ids(self.registry)
        self.assertEqual(len(registered), 6)
        self.assertEqual(registered, self.executors)
        self.assertNotIn(gate.PROVIDER, registered)
        report = gate.inspect(ROOT)
        self.assertEqual(report["classification"], "HELD_SOURCE_REVIEW_ONLY")
        self.assertEqual(self.state(report, "PROVIDER_REGISTRY")["state"], "HELD")
        self.assertEqual(self.state(report, "EXECUTOR_DISPATCH")["state"], "HELD")
        self.assertEqual(len(report["missing_or_unverified"]), 8)

    def test_synthetic_registration_without_dispatch_is_not_ready(self):
        registry = copy.deepcopy(self.registry)
        registry["providers"].append(self.synthetic_btse_row())
        report = gate.evaluate(registry, self.targets, self.executors)
        self.assertEqual(self.state(report, "PROVIDER_REGISTRY")["state"], "SOURCE_MATCH")
        self.assertEqual(self.state(report, "EXECUTOR_DISPATCH")["state"], "HELD")
        self.assertFalse(report["provider_admitted"])

    def test_synthetic_dispatch_without_registration_is_not_ready(self):
        report = gate.evaluate(self.registry, self.targets, self.executors | {gate.PROVIDER})
        self.assertEqual(self.state(report, "PROVIDER_REGISTRY")["state"], "HELD")
        self.assertEqual(self.state(report, "EXECUTOR_DISPATCH")["state"], "SOURCE_MATCH")
        self.assertFalse(report["apply_authorized"])

    def test_synthetic_both_still_require_independent_native_witnesses(self):
        registry = copy.deepcopy(self.registry)
        registry["providers"].append(self.synthetic_btse_row())
        report = gate.evaluate(registry, self.targets, self.executors | {gate.PROVIDER})
        self.assertEqual(len(report["missing_or_unverified"]), 6)
        self.assertEqual(self.state(report, "NATIVE_INGRESS")["state"], "UNKNOWN")
        self.assertEqual(self.state(report, "AUTHORITY")["state"], "UNKNOWN")
        for key in ("native_executed", "provider_admitted", "production_ready",
                    "apply_authorized", "automatic_actions_allowed",
                    "candidate_archive_bytes_reverified"):
            self.assertIs(report[key], False)

    def test_spoofed_provider_id_without_reviewed_metadata_refused(self):
        for row in ({"id": gate.PROVIDER},
                    {"id": gate.PROVIDER, "kind": "official-catalog-control"},
                    dict(self.synthetic_btse_row(), product="different"),
                    dict(self.synthetic_btse_row(), probe="scripts/anything.py")):
            with self.subTest(row=row):
                registry = copy.deepcopy(self.registry)
                registry["providers"].append(row)
                with self.assertRaisesRegex(gate.SourceRefusal,
                                            "BTSE_PROVIDER_ENTRY_UNREVIEWED"):
                    gate.evaluate(registry, self.targets, self.executors)

    def test_duplicate_provider_refused(self):
        registry = copy.deepcopy(self.registry)
        registry["providers"].append(copy.deepcopy(registry["providers"][0]))
        with self.assertRaisesRegex(gate.SourceRefusal, "DUPLICATE_PROVIDER"):
            gate.evaluate(registry, self.targets, self.executors)

    def test_false_provider_and_target_refused(self):
        for value in (None, True, 1, [], {}):
            with self.subTest(value=value):
                registry = copy.deepcopy(self.registry)
                registry["providers"][0]["id"] = value
                with self.assertRaises(gate.SourceRefusal):
                    gate.evaluate(registry, self.targets, self.executors)
        for key, value in (("middleware_commit", "f"*40),
                           ("foundry_profile_blob", True),
                           ("system_version", "TrueNAS-25.10.8")):
            with self.subTest(target_key=key):
                targets = copy.deepcopy(self.targets)
                target = next(x for x in targets["targets"] if x["version"] == gate.TARGET)
                target[key] = value
                with self.assertRaisesRegex(gate.SourceRefusal, "TARGET_IDENTITY_DRIFT"):
                    gate.evaluate(self.registry, targets, self.executors)

    def test_source_pin_drift_refused_without_retry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rel = "config/truenas-capsule-providers.json"
            dest = root/rel
            dest.parent.mkdir(parents=True)
            dest.write_bytes((ROOT/rel).read_bytes() + b"\n")
            with self.assertRaisesRegex(gate.SourceRefusal, "SOURCE_PIN_MISMATCH"):
                gate.read_pinned(root, rel)

    def test_symlink_and_oversize_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rel = "config/truenas-capsule-providers.json"
            dest = root/rel
            dest.parent.mkdir(parents=True)
            dest.symlink_to(ROOT/rel)
            with self.assertRaisesRegex(gate.SourceRefusal, "SOURCE_NOT_REGULAR"):
                gate.read_pinned(root, rel)
            dest.unlink()
            dest.write_bytes(b"x" * (gate.MAX_SOURCE_BYTES + 1))
            with self.assertRaisesRegex(gate.SourceRefusal, "SOURCE_SIZE_REFUSED"):
                gate.read_pinned(root, rel)

    def test_executor_ast_refuses_expression_instead_of_executing(self):
        bad = b'PROVIDER_PORT_ARGS = __import__("os").system("echo should-never-run")\n'
        with self.assertRaisesRegex(gate.SourceRefusal, "EXECUTOR_SOURCE_REFUSED"):
            gate.executor_ids(bad)
        with self.assertRaisesRegex(gate.SourceRefusal, "EXECUTOR_PROVIDER_MAP_ABSENT"):
            gate.executor_ids(b"x = 1\n")

    def test_duplicate_json_and_nonfinite_refused(self):
        for raw, code in ((b'{"x":1,"x":2}', "DUPLICATE_JSON_KEY"),
                          (b'{"x":NaN}', "NONFINITE_JSON")):
            with self.subTest(code=code):
                with self.assertRaisesRegex(gate.SourceRefusal, code):
                    gate.decode(raw)

    def test_deterministic_views_and_no_effects(self):
        one = gate.inspect(ROOT)
        two = gate.inspect(ROOT)
        self.assertEqual(json.dumps(one, sort_keys=True), json.dumps(two, sort_keys=True))
        self.assertEqual(one["candidate_reference"], gate.CANDIDATE)
        self.assertFalse(one["candidate_archive_bytes_reverified"])
        self.assertFalse(one["automatic_actions_allowed"])

    def test_cli_writes_once_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)/"report.json"
            self.assertEqual(gate.main(["--public-ad-root", str(ROOT), "--out", str(out)]), 0)
            report = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(report["classification"], "HELD_SOURCE_REVIEW_ONLY")
            before = out.read_bytes()
            # Existing output is not silently rewritten.
            self.assertEqual(gate.main(["--public-ad-root", str(ROOT), "--out", str(out)]), 2)
            self.assertEqual(out.read_bytes(), before)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-ad-root", type=Path, required=True)
    ROOT = parser.parse_args().public_ad_root
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(GateTests))
    raise SystemExit(0 if result.wasSuccessful() else 1)
