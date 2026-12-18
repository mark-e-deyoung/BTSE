# BTSE S1 — local-only input and queue (no network)

Evidence tier **L0 (contract/logic only)**, built 2026-12-17 on the corrected
S0 tree (B1–B5, N1, H1–H3 independently re-probed at L0). This is the
local-only half of the thinnest-slice S1: input, scopes/ownership, audit,
retention, crash boundaries, and CLI/JSON surfaces against a fake or refusing
engine. **Transport and credentials are deliberately not here** — they need
their own authorization. An independent adversarial review of the first tree
found four claim-level blockers (S1-1..S1-4: 100-row queue/audit blindness,
lone-surrogate raw exception, `tasks`-only store preflight, ownership
oracles/leaks). The independent re-probe found S1-1..S1-4 genuinely fixed
but one claim-level blocker on the new cursor surface (S1-5: a
lone-surrogate pagination cursor was a raw, unaudited exception and a CLI
traceback), plus a pathologically deep torn descriptor raising raw
`RecursionError` at open. This tree carries both fix batches and a
regression test per reproduced defect. Independent re-probe of S1-5 is
still the next step, not a claim made here.

## What this is / is not

An in-process Python library (`btse_s1/`, standard library only) plus a local
operator CLI, wrapping the **unchanged S0 kernel** in the sibling `../s0/`
(`btse_s1/_s0.py` finds it; S0 is never vendored or copied — if there is no
sibling, `btse` must already be on `PYTHONPATH`, e.g. `PYTHONPATH=../s0`).

Not a service on any wire: no socket, listener, HTTP, transport, credential,
token, authentication, libtorrent, DHT, tracker, vantage enforcement,
staging, deployment, or acceptance. A `Principal` is an unauthenticated
in-process object; scopes and ownership are enforced against it so the logic
is testable, but any same-UID caller can construct any principal (the CLI's
`--principal/--scopes` likewise). That is not auth, and no document here
calls it auth. No license is chosen (the owner's gate); plain BTSE naming.

## Synthetic fixtures only, by construction

The only admissible infohash is the domain-separated SHA-1 of a validated
`btse-s1-synthetic-descriptor/v1` (fixture id, simulated observation outcome,
piece length, bounded file shapes; `schemas/`). A descriptor is registered at
construction (operator-installed, shared by design — the CLI builtins) or
supplied in the admission envelope (registered under that principal only)
and must derive exactly the request's infohash/magnet `btih`. Another
principal's fixture is not admissible by hash, and its fixture id neither
blocks nor is revealed by a registration; supplying the descriptor itself
is, of course, knowledge of it. Pre-fix stores migrate their one global
registry to shared rows, which is what those rows effectively were — the
migration does not retroactively privatise them. An unregistered 40-hex value is
`POLICY_BLOCKED / synthetic_fixture_required`. So no real infohash, content,
tracker, peer, or endpoint can be expressed, let alone contacted. Magnets are
reduced by S0 syntax-only parsing; hints are discarded and reported by
sanitised, bounded parameter name (review L1), never by value, never audited.

Input is byte-bounded **before** parsing (`json_input.py`): 16,384 bytes
checked first (stdin/file reads stop at bound+1), then strict UTF-8 (no BOM),
a nesting-depth scan (32, string-aware), then JSON with duplicate keys,
floats, non-finite constants, >19-digit integers, and lone surrogates
(`\ud800` escapes, in keys or values) refused. The dict path gets the same
iterative depth/surrogate walk, so deep or cyclic dicts refuse cleanly too. All refusals
use the frozen S0 codes with narrowing reasons; unknown fields — including
any route/interface/proxy/tracker/credential field — are refused, not ignored.

## Scopes, ownership (M1), audit (M2 in part)

`observe`/`acquire`/`read`/`cancel` are separate scopes, checked before
existence. Read, cancel, queue, and audit are **own-tasks-only**;
cross-principal and absent identifiers return the same `NOT_FOUND`. An
acquisition basis owned by another principal reads as absent *literally*: a
guaranteed-absent ID is substituted and retirement plus the kernel answer in
their own order, so code, reason, and message match a truly absent ID under
valid, nonexistent, expired, or omitted vantages, replay conflicts, retired
identities, and a full queue (the review's ordering oracle, S1-4). Queue
`sequence`/`queue_sequence` are the own-principal position among current own
tasks, never a global row number; audit cursors are random event IDs. What a
shared queue cannot hide, stated plainly: a capacity refusal reveals that
shared active capacity is full at that moment (the kernel's exact global
count is stripped), and FIFO means other work can delay yours. Timing is not
claimed constant. Idempotency keys are namespaced per principal (SHA-256)
before the kernel sees them, so the same caller key under two principals is
two tasks with no key-existence oracle; same principal + same key + same
spec is idempotent, different spec is `CONFLICT`. The kernel-visible
`idempotency_key` in a task record is therefore that digest, not the caller's
string. Operator audit rows sit under a sentinel no `Principal` can hold, so
a principal actually named "operator" reads none of them.

Principal operations and operator worker/retirement write an `s1_audit`
event (random event ID, time, principal, scope, request ID, action, task ID,
outcome, reason code) — including malformed/oversize input, denials, bad
limits/cursors/request IDs/principals (the offending value itself is never
stored), bad retirement arguments, and an empty `run_next`. Precisely not
audited: a successful audit read (it would append to the surface being
paged), `capabilities`, `retention_stats`, and anything on a closed service
(clean `service_closed` refusal). No *service-derived* infohash, magnet,
descriptor, display name, or idempotency key is in the table; caller-chosen
principal/request IDs are stored as supplied, so callers must not encode
sensitive material in IDs. Queue and audit reads are bounded pages (1..100)
with cursors — `after=` the last `task_id` (queue) or `event_id` (audit) of
the previous page, CLI `--after` — so steady state past 100 tombstones or
events is reachable (S1-1). A cursor that is absent, malformed (including a
lone surrogate, or invalid-UTF-8 CLI `--after` argv, S1-5), retired, or
another principal's is one audited `bad_cursor`; restart from the first page. Queue
summaries carry no infohash or result. The kernel's own audit table remains
internal/operator. Worker transitions (`run_next`, retirement) are operator
methods, never principal operations.

## Queue, capacity, engines, retention

Strict FIFO: a trigger writes the `s1_queue` sequence row inside the kernel's
own admission transaction, so order cannot be torn from the task it orders
(tasks predating S1 backfill in `(created_at, task_id)` order, which within
one second may not be original order). `run_next` runs the earliest QUEUED
task only; a policy/concurrency/refusing-engine blocked head refuses and stays
queued — later tasks are not reordered around it. Active capacity and vantage
concurrency are S0's; terminal tombstones consume neither, and there is no
lifetime cap.

Engines: `refusing` (default, S0's) or `fake`. The fake is deterministic,
named `btse-s1-fake-no-network`, and simulates exactly the descriptor's
evidence level — downgraded when the intent (`want_metadata`) or vantage
budget (peer contacts, rate) admits less; `EMPTY_SAMPLE` is not absence.
Fake artifact records carry `fake-` IDs, index-named files, and write no
payload anywhere; the frozen verification-method string is the contract's,
not a claim any piece existed. All records pass through the unchanged S0
validators, claimed window, and budget checks.

Retirement is explicit, consumer-acknowledged, and ledgered
(`s1_retired`): a retired task identity is `CONFLICT / task_retired` rather
than silently recreated with its deterministic fake result ID. Crash window,
honestly: kernel delete and ledger insert are separate connections, so a
crash between them loses the ledger row — named residual, NOT_RUN.

## Crash-boundary matrix (tested at L0, close/reopen + torn-store injection)

| Boundary | Next start |
|---|---|
| Descriptor stored, admission refused/crashed | Harmless orphan descriptor; fixture admits later |
| Admission committed (task+spec+audit+queue sequence, one tx) | QUEUED, sequence preserved |
| Dispatching (before any engine call) | Plain QUEUED |
| Dispatching + cancel intent | CANCELLED |
| RUNNING, with or without cancel intent | UNKNOWN/`crash_recovery`, never auto-retried |
| Terminal tombstone | Unchanged; idempotent replay re-runs nothing |
| Torn task row | S0 quarantine; queue row cascades; sound tasks resume |
| Invalid-UTF-8 TEXT in any store table | Clean `store_text_not_utf8` refusal, nothing deleted |
| Torn/invalid stored descriptor, incl. ~50,000-deep JSON | Clean `store_descriptor_invalid` at open, nothing deleted |
| Wildly wrong/naive clock | `timestamp_out_of_range` at construction and mid-service |
| Retirement delete → ledger insert | **Window**: ledger row can be lost (residual above) |
| SIGKILL/power/disk-full/corrupt DB file | NOT_RUN |

The two S0 reprobe caveats, as far as this layer can take them without
modifying S0: the clock is bound to 1970..2100 UTC on every call, and
invalid-UTF-8 text in *every* store table is detected in a read-only
preflight and refused cleanly, and stored descriptors are re-validated
(shape, hash, fixture id, principal) at open (S1-3). The preflight is a full
scan on open — acceptable at L0 store sizes, a named cost at larger ones. A bytes `text_factory` quarantine would need an S0 seam, since S0
recovery fetches `tasks` before S1 could act; S1 does not recover or delete a
corrupt store. The store root must be a dedicated private directory (created
0700, symlinks refused), which also keeps S0's parent chmod off shared
directories (M5 in part; WAL/SHM sidecar modes remain S0's).

## Residuals carried, plainly

M1 is addressed in this layer (ownership, operator-only worker methods) but
principals remain unauthenticated. **The S1 lock is no longer held across
the engine call** (Stage A lock redesign, 2026-12-18): `run_next` holds it
only to peek the FIFO head and register the dispatch, and again to write
the operator audit row; the kernel's `run_once` runs unlocked (the kernel
already persists the claim before the engine call), the engine callbacks
take the lock themselves, a cancel recorded mid-flight wins at completion,
and `close()` drains in-flight dispatches before closing connections.
Regression coverage is `tests/test_lock_redesign.py`, whose headline test
was recorded failing on the pre-fix tree before the fix. What remains true:
concurrency is still only exercised with the instant fake/refusing engines
and test threads — real-engine timing, transport, and load remain NOT_RUN. Fake
coherence: an `empty_sample` fixture can still acquire a VERIFIED fake
artifact on the acknowledge path, and a known over-budget descriptor or
manifest-pin mismatch ends UNKNOWN post hoc (S0's checkpoint is S4) rather
than being refused at admission. A deleted `s1_queue` row backfills at the
end on reopen (FIFO reorder for that task), and a pre-S1 kernel task with no
descriptor ends UNKNOWN on fake `run_next`, not a clean operator refusal.
M2: S1 audit covers malformed input and is bounded on read, but audit
(including empty-worker polls), the descriptor registry (refused admissions
leave orphan descriptors), and the retired ledger all grow without cap,
eviction, or rotation, and S0 quarantine `raw` rows in the 0600 store can
contain (synthetic, here) infohashes. M3: an omitted
vantage that is later removed still replays as `POLICY_BLOCKED`, not the same
task. M4: S0 validator robustness (unhashable entries raising `TypeError`
inside S0, bool-as-int in two record fields, fractional timestamps) is
unchanged — S1 input parsing cannot reach engine-record validation, and the
fake never produces such records. M5 sidecars, L1 free-form `authorized_by` /
day-long attestation age, unkeyed digest, same-UID out of scope, stored
results not re-judged against budgets/validity/basis, acquisition rate
NOT_RUN, acknowledge-fetch path still has no pre-payload metadata checkpoint
(S4). Schema-validator decision: Python validators stay the executable
contract; schemas are checked ad hoc (see `RESULTS.md`), no new dependency.
The review's named drift is aligned (envelope nulls, control-character
display names); semantic bounds remain the validator's, as the schemas say.

## Running

```sh
cd s1            # sibling ../s0 must exist, or set PYTHONPATH
python3 -m unittest discover -s tests -t . -v
python3 -m btse_s1 --root /path/to/store --engine fake fixtures
python3 -m btse_s1 --root /path/to/store --engine fake admit \
  --principal alice --scopes observe,read --input request.json
python3 -m btse_s1 --root /path/to/store --engine fake run-next
```

Standard library only, no network, generated values only. Refusals print JSON
to stderr and exit 2.

## NOT_RUN

Everything above L0 (isolated swarm, vantage egress negatives, owner-gated
live probe/acquisition, repeat); transport, credentials/HLIB, shared or
remote queues, web/AT surfaces; real engine or attestation; staging, payload,
consumer-ack recording; SIGKILL/power-loss/disk-full/corrupt-file recovery,
the retirement-ledger crash window, audit rotation, load/concurrency under
real threads or clients, arm64, packaging, native work, and acceptance.
Independent re-probe of the S1-5 fix is the next step, not a claim made
here; the S0 suite was not re-run in this lane (S0 unchanged, hash-verified
by the S1 reviewer).
