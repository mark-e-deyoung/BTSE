# BTSE S0 — contracts and kernel (no network)

Evidence tier **L0 (contract/logic only)**. Built 2026-12-17 under the owner's
"Start S0 and the S2 spike" authorization, from the thinnest-real-slice
design (sections 1–8, 10 S0) and the independent review's F1–F7 (plus F10's
busy-window cancel, which is cheap to fix here and expensive later). An
independent review of this code then held S1 transport/credentials on five
blockers B1–B5; an independent re-probe closed B1–B5 at L0 only and found
N1 (completion window not time-bound to dispatch/vantage). A further
independent re-probe closed **N1, H1, and H2 as scoped at L0** and left H3
open narrowly: extreme timestamps and deeply nested row JSON could still
brick start, and a NULL `task_id` row poisoned the store. A fix for exactly
those H3 rows is now in this tree with author regression tests, **pending
independent re-probe — H3 is not claimed closed**, and the M/L residuals
remain (see `RESULTS.md`).

## What this is

- **Four frozen schemas** in `schemas/` (JSON Schema 2020-12,
  `additionalProperties: false` throughout): `btse-vantage/v1`,
  `btse-live-observation/v1`, `btse-task/v1` (task record plus the separate
  `btse-observe-request/v1` / `btse-acquire-request/v1` intents), and
  `btse-staged-artifact/v1`.
- **A single-process Python kernel** (`btse/`, standard library only) over
  SQLite in WAL mode: strict bounded validation, stable refusal codes,
  content-addressed idempotent tasks, scopes, audit, retention, and
  crash-boundary recovery. `btse/contracts.py` is pure validation;
  `btse/kernel.py` owns state. Neither imports a socket or an engine.
- **L0 tests** in `tests/` (stdlib `unittest`, generated values only).

## What this is not

Not a service, transport, CLI, web page, engine, vantage, deployment, or
acceptance of anything. There is no libtorrent, no DHT, no socket, no
credential issuance, no staging filesystem, and no real infohash anywhere.
The only admitted engine (`RefusingEngine`) refuses before any side effect.
Fake engines in tests are in-process doubles returning generated records;
they prove nothing about protocol behaviour. No license is chosen (the owner's
gate), and no branding beyond plain BTSE naming is used.

## Boundaries implemented (ADR-001 via the slice design)

- A vantage is **owner-installed, never request-supplied**. Vantages enter
  only through the `Kernel` constructor; request shapes have no route,
  interface, proxy, tracker, or credential fields, and unknown fields are
  refused rather than ignored. Trackers/LSD/UPnP/NAT-PMP are frozen `false`
  in this slice.
- **Preflight fails closed** before any session could exist: absent, not yet
  valid, expired, epoch mismatch, failed/stale attestation, or protocol not
  admitted all yield `POLICY_BLOCKED` with a narrowing reason, no socket, and
  no fallback vantage. Local state stays readable and blocked tasks stay
  QUEUED and cancellable (known not to have run, never `UNKNOWN`).
- **Probe and acquisition are separate intents** with separate scopes
  (`observe`, `acquire`, `read`, `cancel`). Acquisition needs a current
  `METADATA_VERIFIED` observation for the same infohash/vantage/**epoch**,
  or an explicit acknowledgement that metadata is fetched and policy-checked
  first. With a basis observation the manifest budget is refused at
  admission, before payload work, and the artifact must equal that basis
  (manifest, files, geometry) with or without a caller pin. The
  acknowledge-fetch path has **no recorded metadata checkpoint in S0**, so
  its kernel budget check at completion is post hoc, not pre-payload; S4
  must record that checkpoint before transfer.
- **Evidence is never inferred upward.** An observation carries exactly one
  of `POLICY_BLOCKED`, `TIMEOUT_UNKNOWN`, `EMPTY_SAMPLE` (DHT answered, no
  peers — not global absence), `PEERS_SEEN` (none contacted),
  `METADATA_VERIFIED`, and the validator requires exactly the work that
  earns the level (per-level method sets, DHT queries for any DHT level,
  contacted ≤ returned, BEP9 exactly when a peer was contacted).
  `PIECES_OBSERVED` is not a probe level. A probe that did not request
  metadata may not do BEP9 work at any level, and `POLICY_BLOCKED` is a
  preflight refusal, never a completable engine result.
- **Expiry is kernel policy, not engine assertion:** the kernel stamps
  `expires_at` as `finished_at` + its observation TTL (default 600s) over
  whatever arrived, refuses future-dated or task-predating records beyond
  clock skew, and the validator requires elapsed, duration, and budget to
  agree. Freshness (`CURRENT`/`STALE`) is computed on read, never stored,
  and a stale observation cannot ground an acquisition. Nothing is silently
  refreshed or merged.
- **Peer data is counts only** — the schema has no field an endpoint could
  occupy. Magnet URIs are syntax only, reduced to the v1 `btih`; tracker and
  peer hints are discarded and reported by parameter name, never by value.
- **Files are named by index** (`000000`, …); torrent names survive only as
  length-capped untrusted display strings. Artifacts carry a logical
  `landing_id`, not a host path, and `consumer_ack: null` at publication.
- **Infohashes stay out of the audit table** (principal, scope, request ID,
  action, task ID, outcome only).

## Kernel decisions

- **Journal: single-process Python + stdlib SQLite (WAL, `synchronous=FULL`)**,
  per the design's recommendation — semantics ported, stack not. This deletes
  the Go bridge and external event-tool closures (F8) and makes admission one
  transaction. The unkeyed spec digest is a torn-record detector, **not**
  tamper-evidence; a same-UID attacker remains out of scope (F3, said out
  loud).
- **Identity:** task ID is SHA-256 over `(intent, infohash, vantage_id,
  idempotency_key)`. Idempotency keys are globally unique in S0 (one owner;
  callers should use UUIDs): same key + same normalised spec returns the same
  task even if terminal or the vantage has expired; same key + different spec
  is `CONFLICT`. A magnet and its infohash are the same spec.
- **States:** `QUEUED → RUNNING → VERIFIED | CANCELLED | UNKNOWN`, with
  dispatch as a recorded sub-state of QUEUED. `VERIFIED` is a task state, not
  an evidence upgrade: for `observe` it means the record was validated and
  stored at its own level; for `acquire` the artifact validator already
  requires every piece verified. `UNKNOWN` is never auto-retried; asking
  again is a new key and a new task.
- **Cancel:** durable intent first in every non-terminal window, including
  dispatch (F10). Queued work cancels immediately; dispatching work cancels
  at finish-dispatch before any engine call; running work reads `CANCELLED`
  only after worker acknowledgement, and cancel intent wins over a late
  completion.
- **Retention (F4 fixed in code):** only QUEUED+RUNNING consume active
  capacity; there is no lifetime enrollment limit. Terminal tasks are
  tombstones retained for idempotency and history. Eviction is an explicit,
  acknowledged, audited operator act (`retire_tombstones`), never a side
  effect of admission or restart.
- **Crash boundaries (F5 class fixed at S0 size; H3 deepened, then narrowed
  again by re-probe):** admission commits task, spec, and audit in one
  transaction. On start each row is checked independently and deeply —
  string task identity, state/flag/column domains, request and spec shape,
  semantics, and digest, state/result/cause/claim coherence, and a stored
  result fully re-validated and bound to its task. Vantage budgets and
  validity and cross-row basis equality are **not** re-judged, so history
  survives vantage removal or re-admission; stored results must not be read
  as re-proved against budgets, validity, or basis. Event/config timestamps
  are kernel-bounded to 1970-01-01..2100-01-01 UTC (a stored observation's
  expiry is bound instead by its 1..3600s TTL after a bounded finish), row
  JSON is checked against its contract byte bound before parsing with
  parser-exhausting nesting treated as torn, quarantine deletes by `rowid`
  (new stores are `task_id NOT NULL`; a legacy NULL/blob identity is removed,
  not left consuming capacity or entering a duplicate set), and the per-row
  check is an isolation boundary: any exception from validating that one
  row quarantines it with a reason, while database failures are not caught.
  Valid QUEUED resumes (a torn dispatch is plain QUEUED, since dispatch
  precedes any engine call), RUNNING becomes `UNKNOWN/crash_recovery`,
  queued cancel intent is honoured, and duplicate result IDs among rows
  that pass the deep check are quarantined as an ambiguous set, never kept
  by arbitrary choice. That is the tested torn-row behaviour, not an
  absolute: a corrupt SQLite file, disk-full, or other database failure is
  not recovered here, and the H3 follow-up is pending independent re-probe.
- **Budgets (H2 judged, not just recorded):** probe budget is clamped to the
  vantage budget with both values recorded and elapsed/duration judged
  against it; `peers_contacted` may not exceed `max_peers_contacted`; the
  optional `max_bytes_per_second` is judged on an observation's recorded
  aggregate (bytes in + out over elapsed seconds); concurrency at dispatch
  and torrent bytes/files at acquisition admission and completion are
  enforced. An artifact record carries no network byte counters, so
  acquisition rate cannot be kernel-judged in this contract — a real
  engine/placement must enforce it, NOT_RUN. Staged-byte and free-space
  budgets belong to the staging slice (S4) and are not simulated here.
- **Dispatch and engine windows:** `finish_dispatch` re-preflights, so a
  vantage that expired (or whose attestation went stale) during placement
  returns the task to plain QUEUED with an audit instead of running it;
  acquisition requires DHT, since discovery is DHT-only. The requeue on
  `ENGINE_NOT_AVAILABLE` is trusted only from the S0 refusing engine itself,
  and a cancel recorded in that window resolves at once; any other engine
  refusal, failure, or invalid/mismatched record is `UNKNOWN` with its
  cause, never stranded RUNNING and never auto-retried.
- **Claimed window (N1):** `finish_dispatch` records an internal claim time
  (not a wire-contract field; legacy stores backfill it from the audit
  table). Recorded work may not predate the claim, be future-dated, or fall
  outside vantage validity, beyond 60s clock skew; a probe must also finish
  inside claim + budget + 5s teardown slack + skew, so a task claimed
  legitimately and completed days later cannot read VERIFIED/CURRENT. The
  acquire contract has no duration budget, so acquisition is bounded by
  claim and validity only. In-window work submitted late is accepted and an
  observation then reads STALE. Extreme record, row, vantage, or clock times
  are a `timestamp_out_of_range` refusal, never a raw `OverflowError`; an
  out-of-range vantage fails at install. Result IDs are unique **in the live
  store** across observations and artifacts (H1: checked at completion,
  unique index as backstop) — retiring a tombstone or quarantining its row
  frees the ID, so if archived records must never collide, S1 retention
  needs a retired-ID ledger or kernel-minted UUIDs.
- **Scopes without credentials:** `Principal(principal_id, scopes)` is the
  kernel interface. S1 must bind it to short-lived local token files before
  any transport exists; HLIB-shaped is not HLIB.

## Stable refusal codes

A code never changes meaning; `Refusal.reason` narrows the cause (for
example `POLICY_BLOCKED` / `vantage_expired`) and `message` says what would
unblock, so an agent stops instead of routing around.

| Code | Meaning |
|---|---|
| `INVALID_REQUEST` | The request or record is malformed or semantically invalid. |
| `UNKNOWN_FIELD` | A field outside the frozen schema was supplied; nothing is ignored. |
| `REQUEST_TOO_LARGE` | The encoded request or record exceeds its size bound. |
| `INVALID_INFOHASH` | The infohash is not a BitTorrent v1 40-hex SHA-1 value. |
| `INVALID_MAGNET` | The magnet URI has no usable v1 btih; hints are never followed. |
| `SCOPE_DENIED` | The principal does not hold the scope this operation requires. |
| `POLICY_BLOCKED` | No admitted vantage permits this work now (absent, expired, epoch mismatch, stale/failed attestation, or protocol not admitted). Nothing was contacted and no fallback was attempted. |
| `CONFLICT` | The idempotency key already names a different specification. |
| `CAPACITY_EXCEEDED` | Active (QUEUED+RUNNING) capacity or vantage concurrency is full. Terminal tombstones never count against this. |
| `NOT_FOUND` | No task or record exists under that identifier. |
| `TASK_TERMINAL` | The task is already VERIFIED, CANCELLED, or UNKNOWN. |
| `INVALID_TRANSITION` | The requested state transition is not permitted from the current state (including any automatic retry of UNKNOWN). |
| `ENGINE_NOT_AVAILABLE` | No engine is admitted in this slice; trusted only from the S0 refusing engine, before any side effect, so the task remains QUEUED. |
| `OBSERVATION_NOT_VERIFIED` | Acquisition named an observation that is absent, not METADATA_VERIFIED, stale, or for a different infohash/vantage/epoch. |
| `MANIFEST_POLICY_EXCEEDED` | A verified manifest exceeds the vantage byte or file budget. Refused at admission, before payload work, when a basis observation supplies the manifest; post hoc on the acknowledge-fetch path, which has no S0 metadata checkpoint (S4 must add one). |

## Running the tests

```sh
cd s0
python3 -m unittest discover -s tests -t . -v
```

Standard library only, no network, generated values only. Exact results are
in `RESULTS.md`.

## NOT_RUN

- Everything above L0: isolated swarm (L1), fake-vantage egress negatives
  (L2), and the owner-gated live probe/acquisition (L3/L4) and repeat (L5).
- Whether libtorrent can guarantee a no-announce/no-store/no-payload metadata
  probe — the S2 spike's question. If it cannot, probes stop at `PEERS_SEEN`
  and metadata moves inside acquisition; these contracts survive either way.
- Transport (Unix socket), credential issuance/rotation, CLI, web surface,
  capabilities document, and any assistive-technology acceptance.
- Real attestation production and placement enforcement (S3): S0 consumes an
  owner-supplied attestation snapshot and checks its age; it observes no
  interface, route, or namespace.
- Staging, streaming verification, landing, consumer-ack recording, staged-
  byte/free-space budgets, and payload retention (S4). S0 validates artifact
  records; it writes no payload.
- Concurrency under load, multi-client behaviour, disk-full behaviour,
  long-run audit growth/rotation, arm64, packaging, and every native
  embodiment. A corrupt SQLite file itself (as opposed to torn rows) is not
  recovered here.
- Independent re-probe of the H3 follow-up fix (B1–B5 and N1/H1/H2 as scoped
  were independently re-probed and closed at L0 only): author tests pass,
  and H3 is not claimed closed until a reviewer who did not write the
  follow-up re-probes the reproduced rows plus regressions. The M/L
  residuals in `RESULTS.md` are unfixed, and acquisition rate enforcement
  is NOT_RUN (no network counters in the artifact contract).

## Open questions for S1

1. Credential binding: token-file format, issuer command, expiry and
   revocation mechanics, and whether idempotency keys stay global or become
   per-principal once principals are real.
2. Observation retention: how long tombstoned observations and audit events
   are kept, and the bounded-sink/rotation policy (F7's other half).
3. Does a `POLICY_BLOCKED` dispatch stay QUEUED indefinitely (S0 behaviour),
   or should expiry of a pinned epoch eventually terminal-cancel with a
   receipt?
4. Consumer-ack recording: who may ack, under which scope, and how staged
   bytes are released — needs S4's landing design to answer honestly.
5. Worker model: in-process threads versus a child process per task, and
   where cancel escalation timers live once a real engine can hang.
6. `capabilities` document content and the EN/DE/TH localisation of refusal
   messages (codes stay fixed).
