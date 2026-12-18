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
