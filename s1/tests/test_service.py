import json

from btse_s1 import Principal, descriptor_infohash, synthetic_vantage
from tests.helpers import (ALICE, BOB, DESCRIPTORS, READER, T0, ServiceCase,
                           acquire, observe)


class ScopesAndOwnership(ServiceCase):
    def test_each_scope_separately_required(self):
        service = self.service()
        task = service.admit(ALICE, observe("s-1"))["task"]
        nobody = Principal("alice", set())
        self.assertRefusal("SCOPE_DENIED", service.admit, nobody, observe("s-2"))
        self.assertRefusal("SCOPE_DENIED", service.admit, READER, acquire("s-3"))
        self.assertRefusal("SCOPE_DENIED", service.read, nobody, task["task_id"])
        self.assertRefusal("SCOPE_DENIED", service.cancel, READER, task["task_id"])
        self.assertRefusal("SCOPE_DENIED", service.queue, nobody)
        self.assertRefusal("SCOPE_DENIED", service.audit, nobody)
        # Observe+read cannot acquire or cancel: scopes are not a ladder.
        agent = Principal("alice", {"observe", "read"})
        self.assertRefusal("SCOPE_DENIED", service.cancel, agent, task["task_id"])

    def test_cross_principal_reads_as_absent(self):
        service = self.service()
        task = service.admit(ALICE, observe("o-1", want_metadata=True))["task"]
        service.run_next()
        for call in (service.read, service.cancel):
            refusal = self.assertRefusal("NOT_FOUND", call, BOB, task["task_id"])
            self.assertEqual(refusal.reason, "task_not_found")
        absent = self.assertRefusal("NOT_FOUND", service.read, BOB, "0" * 64)
        self.assertEqual(absent.reason, "task_not_found")  # same answer
        self.assertEqual(service.queue(BOB), [])
        self.assertTrue(all(e["principal"] == "bob"
                            for e in service.audit(BOB)))
        # Bob cannot ground an acquisition on Alice's observation either.
        result_id = service.read(ALICE, task["task_id"])["result_id"]
        refusal = self.assertRefusal(
            "OBSERVATION_NOT_VERIFIED", service.admit, BOB,
            acquire("o-2", observation_id=result_id,
                    acknowledge_metadata_fetch=...))
        self.assertEqual(refusal.reason, "observation_absent")

    def test_idempotency_per_principal_and_conflict(self):
        service = self.service()
        first = service.admit(ALICE, observe("same-key"))
        again = service.admit(ALICE, observe("same-key"))
        self.assertTrue(again["idempotent"])
        self.assertEqual(again["task"]["task_id"], first["task"]["task_id"])
        self.assertEqual(again["queue_sequence"], first["queue_sequence"])
        self.assertRefusal("CONFLICT", service.admit, ALICE,
                           observe("same-key", budget_seconds=31))
        self.assertRefusal("CONFLICT", service.admit, ALICE, acquire("same-key"))
        # The same caller key under Bob is Bob's own task, not a conflict
        # that would reveal Alice's key exists.
        bobs = service.admit(BOB, observe("same-key", budget_seconds=31))
        self.assertNotEqual(bobs["task"]["task_id"], first["task"]["task_id"])
        self.assertEqual(service.read(BOB, bobs["task"]["task_id"])["principal"],
                         "bob")


class QueueAndFakeEngine(ServiceCase):
    def test_strict_fifo_and_summaries_without_infohash(self):
        service = self.service()
        ids = [service.admit(ALICE, observe(f"q-{n}"))["task"]["task_id"]
               for n in range(3)]
        queue = service.queue(ALICE)
        self.assertEqual([row["task_id"] for row in queue], ids)
        self.assertNotIn("infohash", json.dumps(queue))
        self.assertEqual([service.run_next()["task_id"] for _ in range(3)], ids)
        self.assertIsNone(service.run_next())

    def test_blocked_head_is_not_reordered_around(self):
        service = self.service(engine="refusing")
        service.admit(ALICE, observe("h-1"))
        service.admit(ALICE, observe("h-2"))
        self.assertRefusal("ENGINE_NOT_AVAILABLE", service.run_next)
        self.assertEqual([r["state"] for r in service.queue(ALICE)],
                         ["QUEUED", "QUEUED"])  # head requeued by S0, order kept

    def test_active_capacity_tombstones_free(self):
        service = self.service(max_active_tasks=2)
        one = service.admit(ALICE, observe("c-1"))["task"]
        service.admit(ALICE, observe("c-2"))
        self.assertRefusal("CAPACITY_EXCEEDED", service.admit, ALICE,
                           observe("c-3"))
        service.cancel(ALICE, one["task_id"])
        service.admit(ALICE, observe("c-3"))  # tombstone consumes nothing
        for n in range(10):  # no lifetime cap
            task = service.run_next()
            self.assertIsNotNone(task)
            service.admit(ALICE, observe(f"c-loop-{n}"))

    def test_fake_observation_levels_exactly(self):
        service = self.service()
        expected = {"fixture-empty": "EMPTY_SAMPLE",
                    "fixture-peers": "PEERS_SEEN",
                    "fixture-timeout": "TIMEOUT_UNKNOWN",
                    "fixture-alpha": "METADATA_VERIFIED"}
        for fixture_id, level in expected.items():
            descriptor = DESCRIPTORS[fixture_id]
            task = service.admit(ALICE, observe(
                "lvl-" + fixture_id, infohash=descriptor_infohash(descriptor),
                want_metadata=True))["task"]
            service.run_next()
            result = service.read(ALICE, task["task_id"])["result"]
            self.assertEqual(result["evidence_level"], level)
            self.assertEqual(result["engine"]["name"], "btse-s1-fake-no-network")
            self.assertTrue(result["observation_id"].startswith("fake-obs-"))
        # Without want_metadata the metadata fixture does no BEP9 work.
        task = service.admit(ALICE, observe("lvl-plain"))["task"]
        service.run_next()
        result = service.read(ALICE, task["task_id"])["result"]
        self.assertEqual((result["evidence_level"], result["methods"]),
                         ("PEERS_SEEN", ["dht_get_peers"]))

    def test_fake_respects_peer_and_rate_budgets(self):
        vantage = synthetic_vantage(T0, max_peers_contacted=0,
                                    max_bytes_per_second=10)
        service = self.service(vantages=[vantage])
        task = service.admit(ALICE, observe("b-1", want_metadata=True))["task"]
        service.run_next()
        result = service.read(ALICE, task["task_id"])["result"]
        self.assertEqual(result["evidence_level"], "PEERS_SEEN")
        self.assertLessEqual(result["work"]["bytes_in"] + result["work"]["bytes_out"],
                             10 * result["elapsed_seconds"])

    def test_observe_then_acquire_fake_artifact(self):
        service = self.service()
        observed = service.admit(ALICE, observe("a-obs", want_metadata=True))["task"]
        service.run_next()
        observation_id = service.read(ALICE, observed["task_id"])["result_id"]
        task = service.admit(ALICE, acquire(
            "a-acq", observation_id=observation_id,
            acknowledge_metadata_fetch=...))["task"]
        done = service.run_next()
        self.assertEqual(done["state"], "VERIFIED")
        artifact = service.read(ALICE, task["task_id"])["result"]
        self.assertTrue(artifact["artifact_id"].startswith("fake-artifact-"))
        self.assertTrue(artifact["landing_id"].startswith("fake-landing-"))
        self.assertEqual([f["stored_name"] for f in artifact["files"]],
                         ["000000", "000001"])  # index, never display name
        self.assertIsNone(artifact["consumer_ack"])
        self.assertEqual(list(self.root.iterdir()),
                         [p for p in self.root.iterdir()
                          if p.name.startswith("btse.sqlite3")])  # no payload

    def test_deterministic_records(self):
        outcomes = []
        for _ in range(2):
            service = self.service()
            task = service.admit(ALICE, observe("det-1", want_metadata=True))["task"]
            service.run_next()
            outcomes.append(service.read(ALICE, task["task_id"])["result"])
            service.close()
            import shutil
            shutil.rmtree(self.root)
        self.assertEqual(outcomes[0], outcomes[1])


class Cancellation(ServiceCase):
    def test_cancel_queued_idempotent_and_terminal(self):
        service = self.service()
        task = service.admit(ALICE, observe("x-1"))["task"]
        self.assertEqual(service.cancel(ALICE, task["task_id"])["state"],
                         "CANCELLED")
        self.assertEqual(service.cancel(ALICE, task["task_id"])["state"],
                         "CANCELLED")
        self.assertIsNone(service.run_next())
        done = service.admit(ALICE, observe("x-2"))["task"]
        service.run_next()
        self.assertRefusal("TASK_TERMINAL", service.cancel, ALICE, done["task_id"])

    def test_cancel_running_wins_over_fake_completion(self):
        holder = {}

        def cancel_inside(task):
            holder["during"] = holder["service"].cancel(ALICE, task["task_id"])

        service = self.service(on_execute=cancel_inside)
        holder["service"] = service
        task = service.admit(ALICE, observe("x-run"))["task"]
        finished = service.run_next()
        self.assertEqual(holder["during"]["state"], "RUNNING")
        self.assertTrue(holder["during"]["cancel_intent"])
        self.assertEqual(finished["state"], "CANCELLED")
        self.assertIsNone(service.read(ALICE, task["task_id"])["result_id"])

    def test_engine_error_becomes_unknown_never_retried(self):
        def explode(task):
            raise RuntimeError("generated failure")

        service = self.service(on_execute=explode)
        task = service.admit(ALICE, observe("x-err"))["task"]
        with self.assertRaises(RuntimeError):
            service.run_next()
        self.assertEqual(service.read(ALICE, task["task_id"])["state"], "UNKNOWN")
        self.assertIsNone(service.run_next())
        again = service.admit(ALICE, observe("x-err"))
        self.assertTrue(again["idempotent"])  # same key re-runs nothing
        self.assertEqual(again["task"]["state"], "UNKNOWN")


class RetentionAndAudit(ServiceCase):
    def test_retirement_ledger_blocks_recreation(self):
        service = self.service()
        task = service.admit(ALICE, observe("r-1", want_metadata=True))["task"]
        service.run_next()
        self.assertRefusal("INVALID_REQUEST", service.retire_tombstones,
                           [task["task_id"]], consumer_acknowledged=False)
        self.assertEqual(service.retire_tombstones(
            [task["task_id"]], consumer_acknowledged=True), 1)
        self.assertRefusal("NOT_FOUND", service.read, ALICE, task["task_id"])
        refusal = self.assertRefusal("CONFLICT", service.admit, ALICE,
                                     observe("r-1", want_metadata=True))
        self.assertEqual(refusal.reason, "task_retired")
        service.admit(ALICE, observe("r-2", want_metadata=True))  # new key fine
        stats = service.retention_stats()
        self.assertEqual((stats["retired"], stats["active"]), (1, 1))

    def test_retire_refuses_active_and_bad_ids(self):
        service = self.service()
        task = service.admit(ALICE, observe("r-3"))["task"]
        self.assertRefusal("INVALID_TRANSITION", service.retire_tombstones,
                           [task["task_id"]], consumer_acknowledged=True)
        self.assertRefusal("INVALID_REQUEST", service.retire_tombstones,
                           ["nope"], consumer_acknowledged=True)
        self.assertRefusal("INVALID_REQUEST", service.retire_tombstones,
                           [], consumer_acknowledged=True)

    def test_audit_bounded_and_sensitive_free(self):
        service = self.service()
        task = service.admit(ALICE, observe("audit-key", want_metadata=True),
                             request_id="req-audit-1")["task"]
        service.run_next()
        service.read(ALICE, task["task_id"])
        events = service.audit(ALICE)
        self.assertEqual(events[0]["request_id"], "req-audit-1")
        text = json.dumps(events)
        for secret in (task["infohash"], "audit-key", "generated-a.bin",
                       "untrusted"):
            self.assertNotIn(secret, text)
        self.assertEqual(len(service.audit(ALICE, limit=1)), 1)
        self.assertRefusal("INVALID_REQUEST", service.audit, ALICE, limit=101)
        self.assertRefusal("INVALID_REQUEST", service.queue, ALICE, limit=0)

    def test_capabilities_tell_the_truth(self):
        caps = self.service().capabilities()
        self.assertFalse(caps["network"])
        self.assertIsNone(caps["transport"])
        self.assertIsNone(caps["credentials"])
        self.assertIn("acceptance", caps["not_run"])

    def test_stale_observation_labelled_and_unusable(self):
        service = self.service()
        task = service.admit(ALICE, observe("st-1", want_metadata=True))["task"]
        service.run_next()
        result_id = service.read(ALICE, task["task_id"])["result_id"]
        self.clock.advance(hours=1)
        self.assertEqual(service.read(ALICE, task["task_id"])["freshness"], "STALE")
        self.assertRefusal("OBSERVATION_NOT_VERIFIED", service.admit, ALICE,
                           acquire("st-2", observation_id=result_id,
                                   acknowledge_metadata_fetch=...))


class MoreBoundaries(ServiceCase):
    def test_vantage_concurrency_head_stays_queued(self):
        service = self.service(vantages=[synthetic_vantage(
            T0, max_concurrent_tasks=1)])
        first = service.admit(ALICE, observe("cc-1"))["task"]
        second = service.admit(ALICE, observe("cc-2"))["task"]
        service._kernel.claim(first["task_id"])  # operator white box: RUNNING
        self.assertRefusal("CAPACITY_EXCEEDED", service.run_next)
        self.assertEqual(service.read(ALICE, second["task_id"])["state"], "QUEUED")

    def test_idempotent_replay_after_expiry_reruns_nothing(self):
        service = self.service()
        task = service.admit(ALICE, observe("ex-1"))["task"]
        service.run_next()
        self.clock.advance(days=8)
        again = service.admit(ALICE, observe("ex-1"))
        self.assertTrue(again["idempotent"])
        self.assertEqual(again["task"]["task_id"], task["task_id"])
        self.assertRefusal("POLICY_BLOCKED", service.admit, ALICE, observe("ex-2"))

    def test_retired_ledger_and_descriptors_survive_restart(self):
        service = self.service()
        task = service.admit(ALICE, observe("rl-1"))["task"]
        service.cancel(ALICE, task["task_id"])
        service.retire_tombstones([task["task_id"]], consumer_acknowledged=True)
        service = self.reopen(service, descriptors=[])
        self.assertRefusal("CONFLICT", service.admit, ALICE, observe("rl-1"))
        self.assertEqual(service.admit(ALICE, observe("rl-2"))["task"]["state"],
                         "QUEUED")  # descriptor persisted, not re-registered

    def test_dict_path_same_bound_and_bad_ids(self):
        service = self.service()
        self.assertRefusal("REQUEST_TOO_LARGE", service.admit, ALICE,
                           observe("big", idempotency_key="x" * 20_000))
        self.assertRefusal("INVALID_REQUEST", service.read, ALICE, "XYZ")
        self.assertRefusal("INVALID_REQUEST", service.read, ALICE, None)
        self.assertRefusal("INVALID_REQUEST", service.admit, "alice", observe())
