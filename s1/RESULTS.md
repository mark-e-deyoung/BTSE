# BTSE S1 results — 2026-12-17

## Stage A addendum — lock redesign, 2026-12-18 (L0)

The S1 lock is no longer held across the engine call. Service-layer only
(`btse_s1/service.py`); the S0 kernel is untouched. `run_next` holds the
lock only to peek the FIFO head and register an in-flight dispatch, runs
`kernel.run_once` unlocked, and re-takes the lock briefly for the operator
audit row; `_descriptor_for`/`_vantage_budgets` take the lock themselves
(engine callbacks); `close()` sets closed, then drains in-flight
dispatches on a condition before closing any connection.

Failing-first, recorded before the fix: the new headline test
`test_lock_not_held_across_engine` was run against the pre-fix tree
(the pre-fix tree) and FAILED in 5.0s with "queue() blocked behind
the engine call: the S1 lock is held across run_once" (the test
self-releases the gate, so the failure terminates).

After the fix: `tests/test_lock_redesign.py` adds 6 tests (lock not held
across a blocking engine; cancel-during-engine wins; crash after claim
recovers UNKNOWN/`crash_recovery`, never VERIFIED, never re-queued;
duplicate/late completion and a racing second dispatch refuse
`INVALID_TRANSITION` with exactly one result; engine exception marks
UNKNOWN with no retry; close drains in-flight and the completion commits
before teardown). Full S1 suite: **73 tests OK** (67 pre-existing,
unmodified, plus the 6 new). S0 suite re-run in this lane: **76 tests
OK**. Independent re-probe of this stage is recorded separately in the
batch report, not claimed here.

Evidence tier **L0 (contract/logic only)**. Author's own tests, run locally
against the unchanged sibling S0 kernel; no network, no engine beyond the
labelled fake, generated synthetic fixtures only. This is not independent
verification and not acceptance. The independent review of the first tree
(49 author tests; 205 reviewer probes) found blockers S1-1..S1-4; the
independent re-probe of that fix batch found them genuinely fixed but one
remaining blocker, S1-5 (surrogate pagination cursor), plus a deep
torn-descriptor edge. This tree is the local S1-5 fix on top, with
`tests/test_review_regressions.py` carrying a test per reproduced defect.
Independent re-probe of S1-5 follows; nothing was pushed in this run.

## Command and exact result

```sh
cd s1
python3 -m unittest discover -s tests -t . -v
```

Python 3.12.3, exit code 0:

```
Ran 67 tests in 0.668s

OK
```

**67 passed, 0 failed, 0 errors, 0 skipped** (10 input, 22 service,
13 crash-boundary, 4 CLI, 18 review regressions; several carry sub-test
matrices).
`python3 -m compileall -q btse_s1 tests` clean. A manual
`python3 -m btse_s1 ... capabilities` subprocess run printed the truthful
L0 capabilities, and a real subprocess with invalid-UTF-8 `--after` argv
bytes (queue and audit) exited 2 with JSON `bad_cursor`, no traceback. Ad hoc, not a test dependency: both S1 schemas are valid
Draft 2020-12 (`jsonschema`, local), the four builtin descriptors validate
against the descriptor schema, envelope nulls validate, and a
control-character display name is refused by the schema as by the validator.

The S0 suite was **not re-run in this fix lane** (an S0 test-support file
failed an execution-risk check for the S1 implementer; not circumvented):
S1 imports the unchanged S0 `btse` package in place (no copy, no edit), the
S1 reviewer hash-verified the S0 tree byte-identical to the landing tree,
and S0's 76 tests plus the independent 161/161 reprobe are recorded in the
S0 packet.

## What the tests actually cover

- **Bounded input:** oversize beats malformed/deep/invalid-UTF-8 (bound
  before decode/parse), exact-bound input passes, empty/BOM/malformed/
  trailing/non-object/duplicate-key/NaN/Infinity/float/exponent/huge-int
  refusal matrix, depth bound exact and string-aware, bounded stream reads,
  bare request and envelope, unknown envelope/request fields including
  route/interface/proxy/tracker/credential, descriptor refusal matrix and
  fixture-id conflict, unregistered/mismatched infohashes refused, magnet
  reduced with hints discarded by sanitised name and absent from audit,
  malformed input audited without content.
- **Scopes/ownership:** each scope separately required (observe+read cannot
  acquire/cancel), cross-principal read/cancel/basis read as absent with the
  same answer as a missing task, own-only queue/audit, per-principal
  idempotency (same caller key, two principals, no oracle), same-key
  idempotent and `CONFLICT` on changed spec/intent, idempotent replay after
  vantage expiry.
- **Queue/engines:** strict FIFO, blocked head not reordered around, active
  capacity with tombstones freeing it and no lifetime cap, vantage
  concurrency, fake levels exactly (`EMPTY_SAMPLE`/`PEERS_SEEN`/
  `TIMEOUT_UNKNOWN`/`METADATA_VERIFIED`, no BEP9 beyond intent, peer/rate
  budgets respected), observe→acquire fake artifact (index-named, `fake-`
  IDs, no payload files), deterministic records, stale labelling.
- **Cancel/retention/audit:** queued, idempotent, terminal, running cancel
  recorded inside fake execution winning over completion, engine error →
  UNKNOWN never retried, acknowledged retirement with ledger blocking
  recreation (including across restart), active/bad-ID retirement refused,
  bounded sensitive-free audit, truthful capabilities.
- **Crash matrix:** queued+sequence, dispatching, dispatching+cancel,
  running ±cancel → UNKNOWN, terminal tombstone, orphan descriptor, torn row
  quarantine with queue cascade, invalid-UTF-8 store refused cleanly, wrong/
  naive clock at construction and mid-service, private-root refusal, expired
  vantage leaving local state usable, acknowledge-path restart. Close/reopen
  and torn-store injection only — not SIGKILL or power loss.
- **CLI:** stdin and file JSON, byte bound on file input, unreadable input,
  stable refusal codes with exit 2, refusing engine, cancel, fixtures,
  capabilities, audit without infohash.

## Review fix batches (S1-1..S1-5), what the regressions cover

- **S1-1 pagination:** 105 cancelled tombstones plus a new QUEUED task page
  through by `after=task_id` (own positions 1..106, queued task reachable);
  105 audit events page by random `after=event_id`; absent/malformed/
  unhashable/cross-principal cursors are one `bad_cursor`; CLI `--after`.
- **S1-2 surrogates/audit:** `\ud800` in a descriptor display name, a JSON
  key, and a value refuse `lone_surrogate`, audited, CLI exit 2 (a real
  surrogate pair still passes); dict path, `validate_descriptor`, and
  `descriptor_infohash` agree. Bad limit, bad explicit request ID, bad
  principal, empty `run_next`, and bad retire arguments are audited without
  storing the offending value.
- **S1-3 store preflight:** invalid-UTF-8 TEXT injected into `s1_audit`,
  `s1_descriptors`, `s1_queue`, and `s1_retired` (plus `tasks` in the crash
  suite) refuses `store_text_not_utf8` at open; torn, wrong-shape,
  row-mismatched, and surrogate descriptor JSON refuses
  `store_descriptor_invalid`; nothing deleted. A simulated pre-fix store
  migrates (global descriptors become shared, audit gains event IDs, old
  operator rows move to the unholdable sentinel).
- **S1-4 oracles/leaks:** cross-principal basis vs absent ID compared on
  exact (code, reason, message) under valid/nonexistent/expired/omitted
  vantage, replay conflict, retired identity, and full queue; Bob's first
  `queue_sequence` is 1, the capacity message carries no digit, a private
  fixture is not admissible by hash by another principal and its fixture id
  does not block them, shared builtins stay shared, and a principal named
  "operator" reads no operator audit. Inherent and now stated, not hidden:
  shared-capacity fullness and FIFO delay are visible; timing is not
  constant.
- **S1-5 surrogate cursor + deep torn descriptor:** `\ud800`/`\udfff` and
  surrogateescaped cursors on queue and audit are exactly the absent-cursor
  `(code, reason, message)`, each audited once with the cursor not stored;
  invalid-UTF-8 CLI `--after` is JSON `bad_cursor` exit 2 on both commands
  (plus the real-argv subprocess check above). A ~50,000-deep stored
  `descriptor_json` refuses `store_descriptor_invalid` at open, not raw
  `RecursionError`; nothing deleted. Fix: cursors must be UTF-8-encodable
  before SQLite binding, and `_stored_descriptor` catches `RecursionError`.
- **Cheap edges:** 10,000-deep and cyclic dicts, unhashable retire ID,
  closed service (`service_closed` on every operation), CLI `--now` near
  year 9999, schema drift (above). Caller-chosen IDs in audit are narrowed
  in the docs rather than banned by pattern — a pattern cannot stop encoding.

## NOT_RUN / residuals

As `README.md`: everything above L0; transport, credentials, shared/remote
queues, real engine/vantage/staging, web/AT; SIGKILL/power/disk-full/corrupt
file, retirement-ledger crash window, audit rotation, real-thread/client
load, arm64, packaging, native, acceptance; S0 suite re-run in this lane
(above); independent re-probe of the S1-5 fix. Residuals: unauthenticated
principals, fake coherence on the acknowledge path and post-hoc
over-budget/pin-mismatch UNKNOWN, unbounded audit/descriptor/retired growth,
deleted queue row backfilling at the end, pre-S1 descriptorless task ending
UNKNOWN, full-scan store preflight on open, M2 quarantine-raw, M3
omitted-vantage replay, M4 S0 validator robustness, M5 sidecars, L1
remainders, same-UID out of scope. Live traffic, vantage authorization,
native work, license, promotion, transport, and credentials remain
owner-gated and were not touched.
