# BTSE Batch 2 addendum — libtorrent engine adapter — 2026-12-18

Stacked on the Stage B head. A real libtorrent engine adapter
(`btse_access/libtorrent_engine.py`) now implements the same
`execute(task)` interface as the fake/refusing engines, in the
protected configuration proven by S2 Stage C run 4 (read-only DHT,
no announce, no store, no payload, `enable_incoming_tcp` off,
`upload_mode` + `default_dont_download` probe torrent, alert
extraction callable-aware with peer tuples preserved). The S1
service gained an `engine_obj` constructor path (the kernel engine
is the supplied object, bound like the fake); the access server and
CLI select it with `--engine libtorrent --engine-config <bindings
JSON>`. Synthetic-fixture policy is unchanged: admission still
refuses unregistered infohashes with
`POLICY_BLOCKED`/`synthetic_fixture_required` before any engine
runs, and the adapter additionally fails closed (task UNKNOWN) on a
claimed task with no binding or no descriptor.

Local evidence (this machine, **no libtorrent installed** — adapter
tests stub the module with the 2.0 method-form binding shapes):

- New adapter suite: **14 tests OK** — alert extraction (method-form
  peers as tuples, string forms), binding validation (non-loopback
  DHT node and bad infohash rejected), protected session settings
  and probe flags, no `dht_announce` call, end-to-end observe →
  VERIFIED `METADATA_VERIFIED` with manifest SHA-256 of the raw
  info bytes, PEERS_SEEN without a metadata intent, EMPTY_SAMPLE,
  TIMEOUT_UNKNOWN, non-loopback peer filtering, admission refusal
  for unregistered hashes (engine never runs), missing binding →
  UNKNOWN, acquire rejected by the adapter.
- Regression: S0 **76 OK**, S1 **73 OK**, access **21 OK** (35 total
  in `s1access`), smoke **PASS (9 steps)**.

Real-libtorrent end-to-end evidence is the public GHA run on branch
`rdte/engine-e2e` (see the receipt on the owning project issue); it is not claimed here.

---

# BTSE Stage B results — 2026-12-18

Evidence tier **L0 (local contract/logic only)**. Author's own tests,
run locally against the Stage A S1 tree over a real Unix socket with
real token files; fake engine only, synthetic fixtures only, no
network beyond the local socket. This is not independent verification
and not acceptance; the independent adversarial re-probe is recorded
in the batch report, not claimed here.

## Commands and exact results

```sh
cd s1access
python3 -m unittest discover -s tests -t .
python3 -m btse_access smoke --workdir /tmp/btse-smoke-run1
cd ../s1 && python3 -m unittest discover -s tests -t .
```

- Stage B suite: **21 tests OK** (repeated runs clean; one early
  development run showed a single error traced to a test-helper
  filename race under parallel token issue, fixed with unique names;
  16 subsequent full/partial runs clean).
- Smoke (real server subprocess, real CLI-issued tokens, reference
  client): **PASS, 9 steps** — health, capabilities truthfulness,
  admit, operator gate refusal, operator run_next → VERIFIED, read,
  admit + cancel, audit, cross-principal NOT_FOUND.
- S1 suite re-run on the Stage A tree in this lane: **73 tests OK**.

## What the suite covers

- **Auth matrix:** no token → `AUTH_REQUIRED`; bad secret / unknown
  token id → `AUTH_INVALID`; expired → `AUTH_EXPIRED`; revoked
  (tombstoned) → `AUTH_REVOKED`; per-scope denials → `SCOPE_DENIED`
  from the library (reader cannot admit, observer cannot read/cancel);
  operator operations with a principal token → `OPERATOR_REQUIRED`.
  Auth failures land in `access-audit.jsonl` with no secret material.
- **Isolation over the wire:** another principal's task reads and
  cancels as `NOT_FOUND`; queue page is empty; audit page contains
  only the caller's own events; the same idempotency key + spec under
  a second principal creates a distinct task.
- **Idempotency:** replay returns `idempotent` with the same task;
  same key + different spec → `CONFLICT`, and the refusal carries a
  non-empty unblock.
- **Framing:** oversize declared length refused from the header
  (`REQUEST_TOO_LARGE`); non-JSON payload → clean `INVALID_REQUEST`
  refusal with no traceback text; a truncated frame does not wedge
  the server (a normal call succeeds after it); unknown op →
  `UNKNOWN_OP`; unknown envelope field / unknown param →
  `UNKNOWN_FIELD`.
- **Permissions:** socket file 0600, socket directory 0700; token
  records and client files 0600 in 0700 directories (token layer).
- **Restart:** server closed with a task QUEUED, a fresh server on
  the same store/socket/tokens reads it back and completes it.
- **Concurrency:** 8 parallel client threads (admit/queue/cancel)
  complete with no errors; the queue drains exactly.
- **Error table:** `errors.json` parses, covers all 15 frozen S0
  codes plus the 8 access-layer codes, every entry with meaning and
  unblock text.
- **Capabilities:** engine/transport/scopes-held/operator reported
  truthfully for the presented token; `EMPTY_SAMPLE` carries its
  not-global-absence meaning; credentials are labelled NOT HLIB;
  `not_run` names the DHT-discovery UNKNOWN.

## NOT_RUN / residuals

As `README.md`: everything above L0; SIGKILL of the server process
mid-dispatch (the boundary is covered in-process by the S0/S1 crash
matrix and Stage A tests; the wire suite restarts between calls, not
mid-frame); token issuance audit beyond the filesystem; access-audit
rotation; real-thread load beyond 8 short-lived clients; arm64;
packaging; acceptance. Independent re-probe of the exact landed head
follows and is recorded separately.
