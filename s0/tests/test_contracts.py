"""L0 contract and refusal-matrix tests.  Logic only; no network claim."""

import base64
import json
import unittest
from datetime import timedelta
from pathlib import Path

from btse import EVIDENCE_LEVELS, TASK_STATES, parse_magnet, validate_artifact
from btse import validate_observation, validate_request, validate_vantage
from btse.contracts import observation_freshness
from tests.support import (INFOHASH, START, KernelCase, acquire_request,
                           artifact, metadata, observation, observe_request,
                           vantage)

SCHEMAS = Path(__file__).resolve().parent.parent / "schemas"
TASK = {"infohash": INFOHASH, "vantage_id": "vantage-a", "vantage_epoch": 1,
        "principal": "owner", "task_id": "a" * 64,
        "spec": {"budget_seconds": 30, "observation_id": None}}


class SchemaFiles(unittest.TestCase):
    def load(self, name):
        return json.loads((SCHEMAS / name).read_text())

    def test_four_frozen_schemas_agree_with_code(self):
        vantage_schema = self.load("btse-vantage-v1.schema.json")
        obs = self.load("btse-live-observation-v1.schema.json")
        task = self.load("btse-task-v1.schema.json")
        staged = self.load("btse-staged-artifact-v1.schema.json")
        self.assertEqual([d["$id"] for d in (vantage_schema, obs, task, staged)],
                         ["urn:btse:schema:btse-vantage-v1",
                          "urn:btse:schema:btse-live-observation-v1",
                          "urn:btse:schema:btse-task-v1",
                          "urn:btse:schema:btse-staged-artifact-v1"])
        self.assertEqual(tuple(obs["properties"]["evidence_level"]["enum"]),
                         EVIDENCE_LEVELS)
        self.assertEqual(tuple(task["$defs"]["task"]["properties"]["state"]["enum"]),
                         TASK_STATES)
        self.assertIn("observe_request", task["$defs"])
        self.assertIn("acquire_request", task["$defs"])
        # Trackers frozen off; peer data is counts with nowhere to put an endpoint.
        protocols = vantage_schema["properties"]["protocols"]["properties"]
        self.assertEqual(protocols["trackers"], {"const": False})
        self.assertEqual(set(obs["properties"]["peers"]["properties"]),
                         {"ipv4_count", "ipv6_count"})
        self.assertFalse(obs["additionalProperties"])
        self.assertIn("consumer_ack", staged["required"])


class Requests(KernelCase):
    def test_bad_infohashes(self):
        for bad in ("xyz", INFOHASH[:39], INFOHASH + "0" * 24, 123, None):
            with self.subTest(bad=bad):
                self.assertRefusal("INVALID_INFOHASH", validate_request,
                                   observe_request(infohash=bad))

    def test_magnet_hints_discarded_and_reported_by_name(self):
        magnet = (f"magnet:?xt=urn:btih:{INFOHASH.upper()}"
                  "&tr=udp%3A%2F%2Fgenerated.invalid%3A1&x.pe=192.0.2.1%3A1"
                  "&dn=generated")
        infohash, discarded = parse_magnet(magnet)
        self.assertEqual(infohash, INFOHASH)
        self.assertEqual(discarded, ["dn", "tr", "x.pe"])
        normalised, reported = validate_request(
            observe_request(infohash=..., magnet=magnet))
        self.assertEqual(normalised["infohash"], INFOHASH)
        self.assertEqual(reported, discarded)

    def test_magnet_base32_and_refusals(self):
        encoded = base64.b32encode(bytes.fromhex(INFOHASH)).decode()
        self.assertEqual(parse_magnet(f"magnet:?xt=urn:btih:{encoded}")[0], INFOHASH)
        for bad in ("magnet:?dn=only", f"magnet:?xt=urn:btih:{INFOHASH}"
                    f"&xt=urn:btih:{INFOHASH}", "https://generated.invalid/x",
                    "magnet:?" + "x" * 3000):
            with self.subTest(bad=bad[:40]):
                self.assertRefusal("INVALID_MAGNET", parse_magnet, bad)

    def test_request_cannot_supply_a_vantage_or_route(self):
        for field in ("route", "interface", "proxy", "tracker", "credential",
                      "placement", "gateway_identity"):
            with self.subTest(field=field):
                self.assertRefusal("UNKNOWN_FIELD", validate_request,
                                   observe_request(**{field: "generated"}))

    def test_oversize_unknown_and_wrong_types(self):
        self.assertRefusal("REQUEST_TOO_LARGE", validate_request,
                           observe_request(idempotency_key="k" * 20_000))
        self.assertRefusal("INVALID_REQUEST", validate_request,
                           observe_request(budget_seconds=True))
        self.assertRefusal("INVALID_REQUEST", validate_request,
                           observe_request(budget_seconds=0))
        self.assertRefusal("INVALID_REQUEST", validate_request,
                           observe_request(magnet=f"magnet:?xt=urn:btih:{INFOHASH}"))
        self.assertRefusal("INVALID_REQUEST", validate_request, {"schema": "nope"})

    def test_acquisition_needs_a_metadata_basis(self):
        self.assertRefusal("INVALID_REQUEST", validate_request,
                           acquire_request(acknowledge_metadata_fetch=False))
        ok, _ = validate_request(acquire_request(
            acknowledge_metadata_fetch=False, observation_id="obs-1"))
        self.assertEqual(ok["observation_id"], "obs-1")

    def test_vantage_boundaries(self):
        validate_vantage(vantage())
        self.assertRefusal("INVALID_REQUEST", validate_vantage,
                           vantage(protocols={"trackers": True}))
        self.assertRefusal("UNKNOWN_FIELD", validate_vantage,
                           vantage(operator_notes="generated"))
        self.assertRefusal("INVALID_REQUEST", validate_vantage,
                           vantage(valid_until=vantage()["valid_from"]))


class Observations(KernelCase):
    def test_each_level_at_exactly_its_own_evidence(self):
        for level in EVIDENCE_LEVELS:
            with self.subTest(level=level):
                record = observation(TASK, level)
                if level == "TIMEOUT_UNKNOWN":
                    record["reason_code"] = "probe_timeout"
                self.assertEqual(validate_observation(record)["evidence_level"], level)

    def test_evidence_never_inferred_upward(self):
        overclaimed = [
            observation(TASK, "EMPTY_SAMPLE", metadata=metadata()),
            observation(TASK, "PEERS_SEEN", work={"peers_contacted": 1}),
            observation(TASK, "METADATA_VERIFIED", methods=["dht_get_peers"]),
            observation(TASK, "POLICY_BLOCKED",
                        work={"dht_queries": 1, "peers_returned": 0,
                              "peers_contacted": 0, "bytes_in": 1, "bytes_out": 1}),
            observation(TASK, "EMPTY_SAMPLE", work={"dht_queries": 0}),
        ]
        for record in overclaimed:
            with self.subTest(level=record["evidence_level"]):
                self.assertRefusal("INVALID_REQUEST", validate_observation, record)

    def test_peer_endpoints_have_nowhere_to_go(self):
        record = observation(TASK, "PEERS_SEEN")
        record["peers"]["endpoints"] = ["192.0.2.1:1"]  # documentation range
        self.assertRefusal("UNKNOWN_FIELD", validate_observation, record)

    def test_counts_manifest_and_staleness(self):
        self.assertRefusal("INVALID_REQUEST", validate_observation,
                           observation(TASK, "PEERS_SEEN",
                                       peers={"ipv4_count": 2, "ipv6_count": 0}))
        bad = observation(TASK, "METADATA_VERIFIED")
        bad["metadata"]["total_bytes"] += 1
        self.assertRefusal("INVALID_REQUEST", validate_observation, bad)
        record = observation(TASK, expires_minutes=10)
        self.assertEqual(observation_freshness(record, START), "CURRENT")
        self.assertEqual(observation_freshness(
            record, START + timedelta(minutes=10)), "STALE")


class Artifacts(KernelCase):
    def test_index_named_files_and_untrusted_display_names(self):
        record = validate_artifact(artifact(TASK))
        self.assertEqual([f["stored_name"] for f in record["files"]],
                         ["000000", "000001"])
        self.assertEqual(record["files"][1]["display_name"], "../untrusted name.txt")
        self.assertIsNone(record["consumer_ack"])
        bad = artifact(TASK)
        bad["files"][1]["stored_name"] = "../untrusted name.txt"
        self.assertRefusal("INVALID_REQUEST", validate_artifact, bad)

    def test_every_piece_and_logical_landing_only(self):
        bad = artifact(TASK)
        bad["verification"]["pieces_verified"] = 1
        self.assertRefusal("INVALID_REQUEST", validate_artifact, bad)
        self.assertRefusal("INVALID_REQUEST", validate_artifact,
                           artifact(TASK, landing_id="/generated/host/path"))
        acked = artifact(TASK, consumer_ack={
            "consumer": "generated-consumer",
            "acknowledged_at": "2026-12-17T11:00:00Z", "reference": "generated"})
        self.assertEqual(validate_artifact(acked)["consumer_ack"]["consumer"],
                         "generated-consumer")


if __name__ == "__main__":
    unittest.main()
