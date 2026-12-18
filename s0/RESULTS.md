# BTSE S0 results — 2026-12-17

Evidence tier **L0 (contract/logic only)**. Author's own tests, run locally;
no network, no libtorrent, generated values only. This is not independent
verification and not acceptance. The first independent review held S1
transport/credentials on blockers B1–B5; an independent re-probe closed
B1–B5 at L0 only (143/143 assertion probes) and found N1. A further
independent re-probe closed **N1, H1, and H2 as scoped at L0** (178/180
assertion probes; the two failures were the H3 overflow bricks) and left H3
open narrowly. This tree now carries a fix for exactly the reproduced H3
rows with author regression tests, **pending independent re-probe — H3 is
not claimed closed**.

## Command and exact result

```sh
cd s0
python3 -m unittest discover -s tests -t . -v
```

Python 3.12.3, exit code 0:

```
Ran 76 tests in 0.577s

OK
```

**76 passed, 0 failed, 0 errors, 0 skipped** (14 contract tests in
`tests/test_contracts.py`, 24 kernel tests in `tests/test_kernel.py`, 13
B1–B5 regressions in `tests/test_blocker_regressions.py`, and 25 N1/H1–H3
regressions in `tests/test_n1_h_regressions.py`; several carry
sub-test matrices, e.g. five preflight refusals, five evidence levels, and
eleven incoherent-evidence cases). `python3 -m compileall -q btse tests`
also clean.

## What the tests actually cover

- **Refusal matrix:** bad/short/v2-length infohashes, magnet tracker/peer
  hints discarded and reported by name (plus base32 `btih`, missing/ambiguous
  `btih`, oversize magnet), request-supplied route/interface/proxy/tracker/
  credential/placement fields, oversize request, bool-as-integer, ambiguous
  subject, acquisition without a metadata basis, trackers-on vantage,
  scope denial for acquire/cancel/read, absent/expired/stale-attestation/
  failed-attestation/protocol-not-admitted vantages (each with
  `socket.socket` patched to raise), epoch mismatch, idempotency conflict on
  changed budget/infohash/intent, weaker/stale/oversize/pin-mismatched
  acquisition bases, evidence overclaims at every level, peer endpoints,
  non-index stored names, partial piece verification, host-path landing IDs.
- **State machine:** content-addressed identity, budget clamping, omitted
  single vantage, idempotent re-admission (including magnet spelling),
  active capacity and vantage concurrency, invalid transitions, terminal
  cancel, result binding to task/vantage/epoch/principal/intent, staleness
  labelling on read, refusing engine leaves the task QUEUED, fake-engine
  success, engine error becomes UNKNOWN.
- **Retention (F4):** 25 admit/cancel cycles at active capacity 2, then
  admission still succeeds; UNKNOWN and VERIFIED tombstones also free
  capacity; tombstone retirement requires acknowledgement and refuses active
  tasks.
- **Crash boundaries (F5):** fault injection directly into SQLite — a torn
  `spec_json` row is quarantined, the kernel starts, the sound task resumes,
  and the torn key can be re-admitted; a spec-digest mismatch is quarantined
  as `torn_spec_digest`; on restart RUNNING becomes `UNKNOWN/crash_recovery`,
  a torn dispatch resumes as QUEUED, and queued cancel intent is honoured.
  WAL mode verified on disk.
- **Cancel (F10):** queued, dispatch busy-window (intent recorded, not lost),
  running with worker acknowledgement, and cancel intent winning over a late
  completion.
- **UNKNOWN:** claim and `run_once` both refuse; same-key re-admission returns
  the UNKNOWN task; only a new key creates new work.
- **Audit:** principal/scope/request ID present, denials recorded, infohash
  absent from the audit table.

- **B1–B5 regressions (the reviewer's probes, as tests):** B1 a 10-year
  engine expiry is stamped over with kernel policy (finished + 600s),
  future-dated (+30 days) and task-predating records refused,
  `elapsed_seconds=86400` on a 30s budget, ran-past-budget, and
  elapsed/duration disagreement refused. B2 eleven incoherent evidence
  records refused (EMPTY_SAMPLE with contacted peers/BEP9, PEERS_SEEN with
  no methods/queries or a contact, METADATA_VERIFIED with no DHT/peers or
  contacted > returned, TIMEOUT_UNKNOWN with no work/queries or BEP9/contact
  disagreement), honest timeouts still validate, BEP9 beyond intent and a
  POLICY_BLOCKED engine completion refused, schema methods empty exactly
  when POLICY_BLOCKED. B3 an epoch-1 observation cannot ground an epoch-2
  acquisition, and an artifact whose manifest, files, or geometry differ
  from its basis is refused without a caller pin. The acknowledge-fetch
  path still has no recorded metadata checkpoint in S0: its budget check is
  post hoc, the packet no longer claims otherwise, and S4 must add that
  checkpoint before transfer. B4 begin, advance three days, finish is
  POLICY_BLOCKED back to plain QUEUED with audit; acquisition requires DHT.
  B5 invalid/mismatched engine records become UNKNOWN with cause, an
  untrusted engine's ENGINE_NOT_AVAILABLE after a side effect is UNKNOWN
  rather than requeued, and a cancel during the refusing engine resolves to
  CANCELLED.

- **N1/H1–H3 regressions (the reviewers' probes, as tests):** N1 a task
  claimed legitimately and completed three days later is refused both after
  vantage expiry (`observation_outside_vantage_validity`) and inside a
  long-lived vantage (`observation_outside_claimed_window`); a pre-claim
  observation, a year-old artifact, a future-dated artifact, and an artifact
  finished after validity are refused; the claim + budget + slack + skew
  deadline passes exact and fails one second past; in-window work submitted
  two days late reads STALE; a refusing-engine requeue gets a fresh claim
  window; a legacy store without the claim column backfills it from audit.
  H1 a duplicate observation ID and an artifact reusing an observation ID
  are refused (`duplicate_result_id`), and legacy duplicate rows are
  quarantined as a set on restart with the sound task resuming. H2
  `peers_contacted=999` against a budget of 2 and an over-rate aggregate are
  refused (`work_budget_exceeded`), exact budgets pass. H3 the original
  probes (VERIFIED with no result; QUEUED with `{"bogus":1}` and
  `cancel_intent=7, dispatching=9`) quarantine without poisoning reads, plus
  a 14-case state-coherence matrix, result binding/times mutations
  (wrong infohash/ID, decade expiry, POLICY_BLOCKED), and spec semantics
  even with a recomputed unkeyed digest.

- **H3 follow-up regressions (the re-probe's reproduced rows, author tests
  only):** a VERIFIED observation created in year 1, an artifact claimed in
  year 1, and a coherent observation at `9999-12-31T23:59:00Z` quarantine
  as `torn_timestamps` with the sound task resuming, instead of an uncaught
  `OverflowError` at start; a QUEUED year-1 row quarantines on restart and
  the sound task then claims and completes; a vantage with
  `valid_until=9999-12-31T23:59:59Z` (or a year-1 `valid_from`) is refused
  at install; extreme observation/artifact completion times and an extreme
  kernel clock are `timestamp_out_of_range` refusals with the task left
  completable; the 1970/2100 boundaries survive, including expiry ten
  minutes past a finish exactly at the upper edge. `request_json` nested
  50,000 deep, deep nesting inside the byte bound, oversize spec, and
  nested/oversize result JSON quarantine without `RecursionError`. In a
  legacy store shape (no `NOT NULL`, no unique index) a NULL `task_id` row
  quarantines by rowid as `torn_identity`, frees the one active capacity
  slot, does not re-quarantine on the next restart, and a NULL row sharing
  a sound VERIFIED row's result ID is removed while the sound row is kept;
  a new store rejects writing NULL identity at all.

## Extra schema check (not a test dependency)

The test suite is standard-library only and checks that the four schema files
parse and agree with code constants. Separately, one ad-hoc local run with the
system `jsonschema` 4.10.3 (network hard-blocked) confirmed all four schema
documents are valid Draft 2020-12 and that generated fixtures validate
against them: vantage, both requests, observe/acquire tasks, a task with
result and freshness, all five evidence levels, and a staged artifact. That
check is not wired into the suite, so S1 should decide whether a schema
validator becomes a dev dependency or the Python validators stay the only
executable contract.

## NOT_RUN

Everything listed under NOT_RUN in `README.md`: L1–L5, the S2
no-announce/no-payload question, transport/credentials/CLI/web/AT, real
attestation and placement enforcement, staging and payload budgets,
load/disk-full/long-run behaviour, packaging and native work, corrupt-
database-file recovery, acquisition rate enforcement (the artifact
contract carries no network byte counters), and independent re-probe of the
H3 follow-up fix. The
ad-hoc fixture schema check above predates the B2 schema conditional and
was not re-run; all four schemas were re-checked as valid Draft 2020-12
documents (jsonschema 4.10.3, local) after it.

## Blockers and remaining residuals

B1–B5 were independently re-probed and closed at L0 only, as were N1
(claimed window), H1 (duplicate result IDs), and H2 (vantage work budgets)
**as scoped** — with the acquisition-rate NOT_RUN above, rate judged on
recorded elapsed seconds, result-ID uniqueness over the live store only
(retirement or quarantine frees an ID; S1 retention owes a retired-ID
ledger or kernel-minted UUIDs if archives must never collide), the 60s skew
as real room, and attestation age not re-judged at completion. The H3
follow-up (timestamp range, row-JSON bounds, rowid quarantine, per-row
isolation) is author tests only, **pending independent re-probe**; stored
results are still not re-judged against vantage budgets, validity, or
cross-row basis, and coherent redigested rows under the unkeyed digest
survive by the stated threat model. Unfixed,
by the review's identities: M1 Scopes have no ownership (worker transitions
must never be transport-exposed as-is), M2 Audit gaps, M3 Idempotency edge,
M4 Validator robustness, M5 Filesystem manners, and L1 (free-form
`authorized_by`, day-long attestation age, unkeyed audit task ID, uncapped
magnet hint names). S1 also needs the credential and retention decisions
listed as open questions in `README.md`; S2's outcome decides which intent
may produce `METADATA_VERIFIED`. Live traffic, vantage authorization,
native work, license, and promotion remain owner-gated and were not touched.
