"""L0 regressions for N1 and H1-H3 from the independent reviews.

Each case reproduces a reviewer probe: a completion window not time-bound
to dispatch/vantage (N1), duplicate result IDs (H1), unenforced vantage
work budgets (H2), and a shallow torn-row check (H3).  Logic only,
generated values, in-process doubles; no network claim, and passing here
is the author's evidence only -- an independent re-probe is still pending.
"""

import json
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone

from btse.contracts import canonical_json, format_timestamp
from btse.kernel import _spec_digest
from tests.support import (OTHER_INFOHASH, OWNER, START, KernelCase,
                           acquire_request, artifact, observation,
                           observe_request, vantage)


def at(**kwargs):
    return format_timestamp(START + timedelta(**kwargs))


class N1ClaimedWindow(KernelCase):
    def test_n1_completed_days_after_vantage_expiry_refused(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        kernel.claim(task["task_id"])
        self.clock.advance(days=3)  # vantage expired after day 1
        refusal = self.assertRefusal(
            "INVALID_REQUEST", kernel.complete, task["task_id"],
            observation(task, started_at=at(days=3),
                        finished_at=at(days=3, seconds=5),
                        expires_at=at(days=3, minutes=10)))
        self.assertEqual(refusal.reason, "observation_outside_vantage_validity")

    def test_n1_completed_days_later_inside_validity_refused(self):
        # A long-lived vantage does not rescue a late probe: the claimed
        # window (claim + budget + slack + skew) binds it on its own.
        kernel = self.kernel(vantages=[vantage(valid_until=at(days=30))])
        task = kernel.admit(OWNER, observe_request())["task"]
        kernel.claim(task["task_id"])
        self.clock.advance(days=3)
        refusal = self.assertRefusal(
            "INVALID_REQUEST", kernel.complete, task["task_id"],
            observation(task, started_at=at(days=3),
                        finished_at=at(days=3, seconds=5),
                        expires_at=at(days=3, minutes=10)))
        self.assertEqual(refusal.reason, "observation_outside_claimed_window")
        self.assertEqual(kernel.get_task(OWNER, task["task_id"])["state"],
                         "RUNNING")

    def test_n1_pre_claim_observation_refused(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        self.clock.advance(minutes=10)
        kernel.claim(task["task_id"])
        # Work after creation but ten minutes before the claim.
        refusal = self.assertRefusal("INVALID_REQUEST", kernel.complete,
                                     task["task_id"], observation(task))
        self.assertEqual(refusal.reason, "observation_predates_claim")

    def test_n1_claimed_window_deadline_boundary(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]  # 30s budget
        kernel.claim(task["task_id"])
        self.clock.advance(seconds=96)
        # Claim + 30 + 5 teardown + 60 skew = +95s; one second past fails.
        refusal = self.assertRefusal(
            "INVALID_REQUEST", kernel.complete, task["task_id"],
            observation(task, started_at=at(seconds=91),
                        finished_at=at(seconds=96),
                        expires_at=at(minutes=10)))
        self.assertEqual(refusal.reason, "observation_outside_claimed_window")
        done = kernel.complete(task["task_id"], observation(
            task, started_at=at(seconds=90), finished_at=at(seconds=95),
            expires_at=at(minutes=10)))
        self.assertEqual(done["state"], "VERIFIED")

    def test_n1_late_submission_of_in_window_work_reads_stale(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]
        kernel.claim(task["task_id"])
        self.clock.advance(days=2)
        kernel.complete(task["task_id"], observation(task))
        self.assertEqual(kernel.get_task(OWNER, task["task_id"])["freshness"],
                         "STALE")

    def test_n1_artifact_times_bound_to_claim_and_validity(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, acquire_request())["task"]
        kernel.claim(task["task_id"])
        # The reviewer's year-old artifact.
        refusal = self.assertRefusal(
            "INVALID_REQUEST", kernel.complete, task["task_id"],
            artifact(task, started_at=at(days=-365),
                     finished_at=at(days=-365, minutes=1)))
        self.assertEqual(refusal.reason, "artifact_predates_claim")
        refusal = self.assertRefusal(
            "INVALID_REQUEST", kernel.complete, task["task_id"],
            artifact(task, finished_at=at(seconds=61)))
        self.assertEqual(refusal.reason, "artifact_future_dated")
        self.clock.advance(days=2)
        refusal = self.assertRefusal(
            "INVALID_REQUEST", kernel.complete, task["task_id"],
            artifact(task, finished_at=at(days=2)))
        self.assertEqual(refusal.reason, "artifact_outside_vantage_validity")
        # No acquisition duration budget exists in the contract: work
        # inside claim and validity, submitted late, still verifies.
        done = kernel.complete(task["task_id"], artifact(
            task, finished_at=at(hours=12)))
        self.assertEqual(done["state"], "VERIFIED")


    def test_n1_requeued_task_gets_a_fresh_claim_window(self):
        kernel = self.kernel()  # refusing engine requeues, claim cleared
        task = kernel.admit(OWNER, observe_request())["task"]
        self.assertRefusal("ENGINE_NOT_AVAILABLE", kernel.run_once,
                           task["task_id"])
        self.clock.advance(minutes=10)
        kernel.claim(task["task_id"])
        done = kernel.complete(task["task_id"], observation(
            task, started_at=at(minutes=10),
            finished_at=at(minutes=10, seconds=5),
            expires_at=at(minutes=20)))
        self.assertEqual(done["state"], "VERIFIED")

    def test_n1_legacy_store_without_claim_column_backfills_from_audit(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request("key-v"))["task"]
        kernel.claim(task["task_id"])
        kernel.complete(task["task_id"], observation(task))
        sound = kernel.admit(OWNER, observe_request("key-s"))["task"]
        kernel.close()
        with sqlite3.connect(self.db) as db:  # pre-N1 store shape
            db.execute("ALTER TABLE tasks DROP COLUMN claimed_at")
        reopened = self.kernel()
        self.assertEqual(reopened.quarantined(), [])
        self.assertEqual(reopened.get_task(OWNER, task["task_id"])["state"],
                         "VERIFIED")
        self.assertEqual(reopened.get_task(OWNER, sound["task_id"])["state"],
                         "QUEUED")


class H1DuplicateResultIds(KernelCase):
    def test_h1_duplicate_observation_id_refused(self):
        kernel = self.kernel()
        first = kernel.admit(OWNER, observe_request("key-1"))["task"]
        kernel.claim(first["task_id"])
        kernel.complete(first["task_id"], observation(first))
        second = kernel.admit(OWNER, observe_request("key-2"))["task"]
        kernel.claim(second["task_id"])
        refusal = self.assertRefusal("INVALID_REQUEST", kernel.complete,
                                     second["task_id"], observation(second))
        self.assertEqual(refusal.reason, "duplicate_result_id")
        self.assertEqual(kernel.get_task(OWNER, second["task_id"])["state"],
                         "RUNNING")
        done = kernel.complete(second["task_id"], observation(
            second, observation_id="obs-2"))
        self.assertEqual(done["state"], "VERIFIED")

    def test_h1_artifact_id_may_not_reuse_observation_id(self):
        kernel = self.kernel()
        self.verified_observation(kernel)
        task = kernel.admit(OWNER, acquire_request(
            acknowledge_metadata_fetch=False, observation_id="obs-1"))["task"]
        kernel.claim(task["task_id"])
        refusal = self.assertRefusal(
            "INVALID_REQUEST", kernel.complete, task["task_id"],
            artifact(task, artifact_id="obs-1"))
        self.assertEqual(refusal.reason, "duplicate_result_id")

    def test_h1_legacy_duplicates_quarantined_not_arbitrary(self):
        kernel = self.kernel()
        ids = []
        for i in (1, 2):
            task = kernel.admit(OWNER, observe_request(f"key-{i}"))["task"]
            kernel.claim(task["task_id"])
            kernel.complete(task["task_id"], observation(
                task, observation_id=f"obs-{i}"))
            ids.append(task["task_id"])
        sound = kernel.admit(OWNER, observe_request("key-sound"))["task"]
        kernel.close()
        with sqlite3.connect(self.db) as db:  # pre-H1 store, generated rows
            db.execute("DROP INDEX tasks_result_id")
            record = json.loads(db.execute(
                "SELECT result_json FROM tasks WHERE task_id = ?",
                (ids[1],)).fetchone()[0])
            record["observation_id"] = "obs-1"
            db.execute("UPDATE tasks SET result_id = 'obs-1', result_json = ?"
                       " WHERE task_id = ?", (canonical_json(record), ids[1]))
        reopened = self.kernel()  # starts; neither duplicate is kept
        self.assertEqual([q["reason"] for q in reopened.quarantined()],
                         ["torn_duplicate_result_id"] * 2)
        self.assertEqual(reopened.get_task(OWNER, sound["task_id"])["state"],
                         "QUEUED")


class H2WorkBudgets(KernelCase):
    def test_h2_peers_contacted_over_budget_refused(self):
        kernel = self.kernel(vantages=[vantage(
            budgets={"max_peers_contacted": 2})])
        task = kernel.admit(OWNER, observe_request(want_metadata=True))["task"]
        kernel.claim(task["task_id"])
        # The reviewer's 999 contacted against a budget of 2.
        refusal = self.assertRefusal(
            "INVALID_REQUEST", kernel.complete, task["task_id"],
            observation(task, "METADATA_VERIFIED",
                        work={"peers_returned": 999, "peers_contacted": 999},
                        peers={"ipv4_count": 999, "ipv6_count": 0}))
        self.assertEqual(refusal.reason, "work_budget_exceeded")
        done = kernel.complete(task["task_id"], observation(
            task, "METADATA_VERIFIED",
            work={"peers_returned": 999, "peers_contacted": 2},
            peers={"ipv4_count": 999, "ipv6_count": 0}))
        self.assertEqual(done["state"], "VERIFIED")  # exact budget passes

    def test_h2_rate_budget_judged_on_recorded_aggregate(self):
        kernel = self.kernel(vantages=[vantage(
            budgets={"max_bytes_per_second": 10})])
        task = kernel.admit(OWNER, observe_request())["task"]
        kernel.claim(task["task_id"])
        # Fixture: 200 bytes over 5 elapsed seconds against 10/s.
        refusal = self.assertRefusal("INVALID_REQUEST", kernel.complete,
                                     task["task_id"], observation(task))
        self.assertEqual(refusal.reason, "work_budget_exceeded")
        done = kernel.complete(task["task_id"], observation(
            task, work={"bytes_in": 25, "bytes_out": 25}))
        self.assertEqual(done["state"], "VERIFIED")  # exact rate passes


class H3TornRows(KernelCase):
    def _inject_and_reopen(self, kernel, sql, params):
        kernel.close()
        with sqlite3.connect(self.db) as db:  # fault injection, generated row
            db.execute(sql, params)
        return self.kernel()

    def test_h3_original_probes_quarantined_reads_unpoisoned(self):
        kernel = self.kernel()
        verified = kernel.admit(OWNER, observe_request("key-v"))["task"]
        kernel.claim(verified["task_id"])
        kernel.complete(verified["task_id"], observation(verified))
        queued = kernel.admit(OWNER, observe_request("key-q"))["task"]
        sound = kernel.admit(OWNER, observe_request("key-sound"))["task"]
        kernel.close()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE tasks SET result_json = NULL, result_id = NULL"
                       " WHERE task_id = ?", (verified["task_id"],))
            db.execute("UPDATE tasks SET result_json = '{\"bogus\":1}',"
                       " cancel_intent = 7, dispatching = 9 WHERE task_id = ?",
                       (queued["task_id"],))
        reopened = self.kernel()  # starts; no KeyError on read
        self.assertEqual(len(reopened.quarantined()), 2)
        self.assertEqual(reopened.get_task(OWNER, sound["task_id"])["state"],
                         "QUEUED")
        for task in (verified, queued):
            self.assertRefusal("NOT_FOUND", reopened.get_task, OWNER,
                               task["task_id"])

    def test_h3_state_coherence_matrix(self):
        # (setup state, torn UPDATE) -- every row must quarantine alone.
        cases = {
            "queued_bogus_result": ("QUEUED", "result_json = '{\"bogus\":1}',"
                                    " result_id = 'obs-x'"),
            "queued_terminal_at": ("QUEUED", f"terminal_at = '{at()}'"),
            "queued_claimed": ("QUEUED", f"claimed_at = '{at()}'"),
            "queued_cause": ("QUEUED", "cause = 'generated'"),
            "running_no_claim": ("RUNNING", "claimed_at = NULL"),
            "running_dispatching": ("RUNNING", "dispatching = 1"),
            "unknown_no_cause": ("UNKNOWN", "cause = NULL"),
            "cancelled_no_intent": ("CANCELLED", "cancel_intent = 0"),
            "verified_no_terminal": ("VERIFIED", "terminal_at = NULL"),
            "verified_cancel_intent": ("VERIFIED", "cancel_intent = 1"),
            "verified_bogus_result": ("VERIFIED",
                                      "result_json = '{\"bogus\":1}'"),
            "bad_flags": ("QUEUED", "cancel_intent = 7"),
            "bad_epoch": ("QUEUED", "vantage_epoch = 0"),
            "blob_request": ("QUEUED", "request_json = X'7b7d'"),
        }
        for name, (state, update) in cases.items():
            with self.subTest(name=name):
                self.db = self.db.with_name(f"{name}.sqlite3")
                kernel = self.kernel()
                task = kernel.admit(OWNER, observe_request("key-t"))["task"]
                if state in ("RUNNING", "UNKNOWN", "VERIFIED"):
                    kernel.claim(task["task_id"])
                if state == "UNKNOWN":
                    kernel.mark_unknown(task["task_id"], "generated_fault")
                elif state == "VERIFIED":
                    kernel.complete(task["task_id"], observation(task))
                elif state == "CANCELLED":
                    kernel.cancel(OWNER, task["task_id"])
                sound = kernel.admit(OWNER, observe_request("key-s"))["task"]
                reopened = self._inject_and_reopen(
                    kernel, f"UPDATE tasks SET {update} WHERE task_id = ?",
                    (task["task_id"],))
                self.assertEqual(len(reopened.quarantined()), 1, name)
                self.assertEqual(
                    reopened.get_task(OWNER, sound["task_id"])["state"], "QUEUED")

    def test_h3_result_binding_and_times_revalidated(self):
        mutations = {
            "wrong_infohash": {"infohash": OTHER_INFOHASH},
            "wrong_result_id": {"observation_id": "obs-other"},
            "decade_expiry": {"expires_at": at(days=3650)},
            "policy_blocked": None,  # replaced below with a coherent record
        }
        for name, changes in mutations.items():
            with self.subTest(name=name):
                self.db = self.db.with_name(f"{name}.sqlite3")
                kernel = self.kernel()
                task = kernel.admit(OWNER, observe_request("key-t"))["task"]
                kernel.claim(task["task_id"])
                kernel.complete(task["task_id"], observation(task))
                kernel.close()
                with sqlite3.connect(self.db) as db:
                    if changes is None:
                        record = observation(task, "POLICY_BLOCKED")
                    else:
                        record = json.loads(db.execute(
                            "SELECT result_json FROM tasks WHERE task_id = ?",
                            (task["task_id"],)).fetchone()[0])
                        record.update(changes)
                    db.execute("UPDATE tasks SET result_json = ?"
                               " WHERE task_id = ?",
                               (canonical_json(record), task["task_id"]))
                self.assertEqual(len(self.kernel().quarantined()), 1, name)

    def test_h3_spec_semantics_even_with_recomputed_digest(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request())["task"]  # 30s requested
        kernel.close()
        with sqlite3.connect(self.db) as db:
            request = json.loads(db.execute(
                "SELECT request_json FROM tasks WHERE task_id = ?",
                (task["task_id"],)).fetchone()[0])
            spec = {"budget_seconds": 60, "requested_budget_seconds": 30,
                    "want_metadata": False}  # budget past the request
            db.execute("UPDATE tasks SET spec_json = ?, spec_sha256 = ?"
                       " WHERE task_id = ?",
                       (canonical_json(spec),
                        _spec_digest(task["task_id"], 1, request, spec),
                        task["task_id"]))
        self.assertEqual([q["reason"] for q in self.kernel().quarantined()],
                         ["torn_spec"])


class H3StartBrickingRows(KernelCase):
    """The H3 re-probe's reproduced rows: extreme timestamps, deeply
    nested/unbounded row JSON, and a NULL task_id poison row."""

    @staticmethod
    def _legacy_store(db):
        # Pre-H3 store shape: task_id TEXT PRIMARY KEY without NOT NULL
        # (SQLite admits NULL there) and no unique result index.
        db.execute("DROP INDEX IF EXISTS tasks_result_id")
        db.execute("ALTER TABLE tasks RENAME TO tasks_current")
        db.execute("""
            CREATE TABLE tasks (
                task_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                intent TEXT NOT NULL, infohash TEXT NOT NULL,
                vantage_id TEXT NOT NULL, vantage_epoch INTEGER NOT NULL,
                principal TEXT NOT NULL, state TEXT NOT NULL,
                cancel_intent INTEGER NOT NULL DEFAULT 0,
                dispatching INTEGER NOT NULL DEFAULT 0,
                request_json TEXT NOT NULL, spec_json TEXT NOT NULL,
                spec_sha256 TEXT NOT NULL, result_json TEXT, result_id TEXT,
                cause TEXT, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL, terminal_at TEXT, claimed_at TEXT)""")
        db.execute("INSERT INTO tasks SELECT * FROM tasks_current")
        db.execute("DROP TABLE tasks_current")

    @staticmethod
    def _copy_row(db, source_id, **changes):
        db.row_factory = sqlite3.Row
        row = dict(db.execute("SELECT * FROM tasks WHERE task_id = ?",
                              (source_id,)).fetchone())
        row.update(changes)
        columns = ", ".join(row)
        db.execute(f"INSERT INTO tasks ({columns})"
                   f" VALUES ({', '.join('?' * len(row))})",
                   tuple(row.values()))

    def test_h3_extreme_timestamps_quarantined_not_bricking_start(self):
        for name in ("verified_created_year_1", "artifact_claimed_year_1",
                     "coherent_observation_9999"):
            with self.subTest(name=name):
                self.db = self.db.with_name(f"{name}.sqlite3")
                kernel = self.kernel()
                if name == "artifact_claimed_year_1":
                    task = kernel.admit(OWNER, acquire_request("key-t"))["task"]
                    kernel.claim(task["task_id"])
                    kernel.complete(task["task_id"], artifact(task))
                else:
                    task = kernel.admit(OWNER, observe_request("key-t"))["task"]
                    kernel.claim(task["task_id"])
                    kernel.complete(task["task_id"], observation(task))
                sound = kernel.admit(OWNER, observe_request("key-s"))["task"]
                kernel.close()
                with sqlite3.connect(self.db) as db:
                    if name == "verified_created_year_1":
                        db.execute("UPDATE tasks SET created_at ="
                                   " '0001-01-01T00:00:00Z' WHERE task_id = ?",
                                   (task["task_id"],))
                    elif name == "artifact_claimed_year_1":
                        db.execute("UPDATE tasks SET claimed_at ="
                                   " '0001-01-01T00:00:00Z' WHERE task_id = ?",
                                   (task["task_id"],))
                    else:
                        record = json.loads(db.execute(
                            "SELECT result_json FROM tasks WHERE task_id = ?",
                            (task["task_id"],)).fetchone()[0])
                        record.update(
                            started_at="9999-12-31T23:58:55Z",
                            finished_at="9999-12-31T23:59:00Z",
                            expires_at="9999-12-31T23:59:59Z")
                        db.execute(
                            "UPDATE tasks SET created_at ="
                            " '9999-12-31T23:58:55Z', updated_at ="
                            " '9999-12-31T23:59:00Z', claimed_at ="
                            " '9999-12-31T23:58:55Z', terminal_at ="
                            " '9999-12-31T23:59:00Z', result_json = ?"
                            " WHERE task_id = ?",
                            (canonical_json(record), task["task_id"]))
                reopened = self.kernel()  # starts; no OverflowError
                self.assertEqual([q["reason"] for q in reopened.quarantined()],
                                 ["torn_timestamps"], name)
                self.assertEqual(
                    reopened.get_task(OWNER, sound["task_id"])["state"], "QUEUED")

    def test_h3_queued_year_1_row_quarantined_sound_task_completes(self):
        # Before the fix this row survived restart and complete() raised a
        # raw OverflowError from created_at - skew.
        kernel = self.kernel()
        torn = kernel.admit(OWNER, observe_request("key-t"))["task"]
        sound = kernel.admit(OWNER, observe_request("key-s"))["task"]
        kernel.close()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE tasks SET created_at = '0001-01-01T00:00:00Z'"
                       " WHERE task_id = ?", (torn["task_id"],))
        reopened = self.kernel()
        self.assertEqual([q["reason"] for q in reopened.quarantined()],
                         ["torn_timestamps"])
        self.assertRefusal("NOT_FOUND", reopened.get_task, OWNER,
                           torn["task_id"])
        reopened.claim(sound["task_id"])
        self.assertEqual(
            reopened.complete(sound["task_id"], observation(sound))["state"],
            "VERIFIED")

    def test_h3_extreme_vantage_refused_at_install(self):
        # valid_until in 9999 used to overflow only at completion.
        for overrides in ({"valid_until": "9999-12-31T23:59:59Z"},
                          {"valid_from": "0001-01-01T00:00:00Z"}):
            with self.subTest(overrides=overrides):
                refusal = self.assertRefusal(
                    "INVALID_REQUEST", self.kernel,
                    vantages=[vantage(**overrides)])
                self.assertEqual(refusal.reason, "timestamp_out_of_range")

    def test_h3_extreme_completion_times_are_refusals_not_overflows(self):
        kernel = self.kernel()
        task = kernel.admit(OWNER, observe_request("key-o"))["task"]
        kernel.claim(task["task_id"])
        for times in ({"started_at": "9999-12-31T23:58:55Z",
                       "finished_at": "9999-12-31T23:59:00Z",
                       "expires_at": "9999-12-31T23:59:59Z"},
                      {"started_at": "0001-01-01T00:00:00Z",
                       "finished_at": "0001-01-01T00:00:05Z",
                       "expires_at": "0001-01-01T00:10:00Z"}):
            refusal = self.assertRefusal(
                "INVALID_REQUEST", kernel.complete, task["task_id"],
                observation(task, **times))
            self.assertEqual(refusal.reason, "timestamp_out_of_range")
        self.assertEqual(kernel.get_task(OWNER, task["task_id"])["state"],
                         "RUNNING")
        kernel.complete(task["task_id"], observation(task))
        acquire = kernel.admit(OWNER, acquire_request("key-a"))["task"]
        kernel.claim(acquire["task_id"])
        refusal = self.assertRefusal(
            "INVALID_REQUEST", kernel.complete, acquire["task_id"],
            artifact(acquire, finished_at="9999-12-31T23:59:59Z"))
        self.assertEqual(refusal.reason, "timestamp_out_of_range")
        # An extreme kernel clock is a refusal too, not now + skew overflow.
        self.clock.now = datetime(9999, 12, 31, 23, 59, 59,
                                  tzinfo=timezone.utc)
        refusal = self.assertRefusal("INVALID_REQUEST", kernel.complete,
                                     acquire["task_id"], artifact(acquire))
        self.assertEqual(refusal.reason, "timestamp_out_of_range")
        self.clock.now = START + timedelta(minutes=1)
        self.assertEqual(
            kernel.complete(acquire["task_id"], artifact(acquire))["state"],
            "VERIFIED")

    def test_h3_timestamp_range_boundaries_survive(self):
        kernel = self.kernel()
        low = kernel.admit(OWNER, observe_request("key-low"))["task"]
        edge = kernel.admit(OWNER, observe_request("key-edge"))["task"]
        kernel.claim(edge["task_id"])
        kernel.complete(edge["task_id"], observation(
            edge, observation_id="obs-edge"))
        kernel.close()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE tasks SET created_at = '1970-01-01T00:00:00Z'"
                       " WHERE task_id = ?", (low["task_id"],))
            # Finished exactly at the upper edge; kernel-style expiry ten
            # minutes past it stays readable via the TTL difference.
            record = json.loads(db.execute(
                "SELECT result_json FROM tasks WHERE task_id = ?",
                (edge["task_id"],)).fetchone()[0])
            record.update(started_at="2099-12-31T23:59:55Z",
                          finished_at="2100-01-01T00:00:00Z",
                          expires_at="2100-01-01T00:10:00Z")
            db.execute("UPDATE tasks SET created_at = '2099-12-31T23:59:55Z',"
                       " updated_at = '2100-01-01T00:00:00Z',"
                       " claimed_at = '2099-12-31T23:59:55Z',"
                       " terminal_at = '2100-01-01T00:00:00Z',"
                       " result_json = ? WHERE task_id = ?",
                       (canonical_json(record), edge["task_id"]))
        reopened = self.kernel()
        self.assertEqual(reopened.quarantined(), [])
        self.assertEqual(reopened.get_task(OWNER, low["task_id"])["state"],
                         "QUEUED")
        self.assertEqual(reopened.get_task(OWNER, edge["task_id"])["state"],
                         "VERIFIED")

    def test_h3_nested_and_oversize_row_json_quarantined(self):
        cases = {
            # The re-probe's 50,000-deep request (also past the byte bound),
            # deep nesting inside the bound, and unbounded spec/result.
            "request_nested_50000": ("QUEUED", "request_json",
                                     "[" * 50_000 + "]" * 50_000),
            "request_nested_in_bound": ("QUEUED", "request_json",
                                        "[" * 4_000 + "]" * 4_000),
            "spec_oversize": ("QUEUED", "spec_json",
                              '{"x":"' + "a" * 20_000 + '"}'),
            "result_nested_50000": ("VERIFIED", "result_json",
                                    "[" * 50_000 + "]" * 50_000),
            "result_oversize": ("VERIFIED", "result_json",
                                '{"x":"' + "a" * 4_200_000 + '"}'),
        }
        for name, (state, column, value) in cases.items():
            with self.subTest(name=name):
                self.db = self.db.with_name(f"{name}.sqlite3")
                kernel = self.kernel()
                task = kernel.admit(OWNER, observe_request("key-t"))["task"]
                if state == "VERIFIED":
                    kernel.claim(task["task_id"])
                    kernel.complete(task["task_id"], observation(task))
                sound = kernel.admit(OWNER, observe_request("key-s"))["task"]
                kernel.close()
                with sqlite3.connect(self.db) as db:
                    db.execute(f"UPDATE tasks SET {column} = ?"
                               " WHERE task_id = ?", (value, task["task_id"]))
                reopened = self.kernel()  # starts; no RecursionError
                self.assertEqual(len(reopened.quarantined()), 1, name)
                self.assertEqual(
                    reopened.get_task(OWNER, sound["task_id"])["state"], "QUEUED")

    def test_h3_null_task_id_legacy_row_does_not_consume_capacity(self):
        kernel = self.kernel(max_active_tasks=1)
        sound = kernel.admit(OWNER, observe_request("key-s"))["task"]
        kernel.close()
        with sqlite3.connect(self.db) as db:
            self._legacy_store(db)
            self._copy_row(db, sound["task_id"], task_id=None,
                           idempotency_key="key-null")
        reopened = self.kernel(max_active_tasks=1)
        self.assertEqual([q["reason"] for q in reopened.quarantined()],
                         ["torn_identity"])
        self.assertEqual(reopened.get_task(OWNER, sound["task_id"])["state"],
                         "QUEUED")
        reopened.cancel(OWNER, sound["task_id"])
        # The poison row is gone, so the one active slot is really free.
        self.assertEqual(
            reopened.admit(OWNER, observe_request("key-new"))["task"]["state"],
            "QUEUED")
        # And it does not re-quarantine on the next restart.
        reopened.close()
        self.assertEqual(len(self.kernel(max_active_tasks=1).quarantined()), 1)

    def test_h3_null_duplicate_quarantined_sound_result_kept(self):
        kernel = self.kernel()
        sound = kernel.admit(OWNER, observe_request("key-s"))["task"]
        kernel.claim(sound["task_id"])
        kernel.complete(sound["task_id"], observation(sound))
        kernel.close()
        with sqlite3.connect(self.db) as db:
            # New stores are NOT NULL: the poison row cannot be written.
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("UPDATE tasks SET task_id = NULL")
            self._legacy_store(db)
            self._copy_row(db, sound["task_id"], task_id=None,
                           idempotency_key="key-null")  # same result_id
        reopened = self.kernel()
        self.assertEqual([q["reason"] for q in reopened.quarantined()],
                         ["torn_identity"])
        kept = reopened.get_task(OWNER, sound["task_id"])
        self.assertEqual(kept["state"], "VERIFIED")
        self.assertEqual(kept["result_id"], "obs-1")


if __name__ == "__main__":
    unittest.main()
