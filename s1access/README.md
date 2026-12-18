# BTSE Stage B — local access layer for automation and agents (L0)

The S1 library, reachable by automation and reasoning agents over the
one transport this slice admits: a **Unix domain socket** (file mode
0600 in a 0700 directory, same machine, owner only). No TCP listener,
no HTTP server, nothing else network-shaped. The engine behind it is
the fake or refusing engine only; no libtorrent, no real infohash, no
traffic. Evidence tier **L0**; nothing here is acceptance.

Built 2026-12-18 on the Stage A tree (S1 lock redesign: the service
lock is not held across the engine call, so concurrent wire callers
are not serialised behind a dispatch).

## Wire protocol (btse-access/v1)

- Frame: 4-byte unsigned big-endian length, then that many bytes of
  UTF-8 JSON — one request object per frame, replies framed the same
  way. The request bound is the S1 input bound (16,384 bytes), refused
  from the header before the payload is read; responses are bounded
  at 262,144 bytes and every list operation is paged.
- Request: `{"op": ..., "request_id": ..., "auth": {"token_id": ...,
  "secret": ...}, "params": {...}}`. Unknown envelope fields, unknown
  params, and unknown operations are refused, never ignored.
- Reply: `{"ok": true, "request_id": ..., "result": ...}` or
  `{"ok": false, "request_id": ..., "error": {"code", "reason",
  "message", "unblock"}}`. No traceback ever reaches the wire; an
  unexpected server failure is `INTERNAL` with the detail kept in the
  server log.
- Payload JSON is parsed with the S1 strict parser (byte bound first,
  then strict UTF-8, depth scan, duplicate keys / floats / non-finite
  constants / lone surrogates refused).

## Operations (parity with the S1 library)

| op | who | library call |
|---|---|---|
| `health` | no token | liveness only, no data |
| `capabilities` | any valid token | truthful capability document (below) |
| `admit` | scope per intent (`observe`/`acquire`) | `Service.admit` |
| `read` | scope `read`, own tasks only | `Service.read` |
| `queue` | scope `read`, own tasks, paged | `Service.queue` |
| `cancel` | scope `cancel`, own tasks only | `Service.cancel` |
| `audit` | scope `read`, own events, paged | `Service.audit` |
| `run_next` | **operator token only** | `Service.run_next` |
| `retire` | **operator token only** | `Service.retire_tombstones` |
| `retention` | **operator token only** | `Service.retention_stats` |

The wire is not a weaker path around the library: the token resolves
to the same `Principal` the library checks, and every call goes
through the same methods, so validation, refusal codes, ownership
oracle-resistance, idempotency/CONFLICT, and audit are identical to
in-process use.

## Tokens (HLIB-shaped, local, NOT HLIB)

`python3 -m btse_access tokens issue --tokens-dir D --out alice.json
--subject alice --scopes observe,acquire,read,cancel [--operator]
[--ttl-hours 24]` writes a server record (0600, in a 0700 directory)
holding only the secret's SHA-256, and the client token file (0600)
holding the secret. Records carry issuer `btse-local-operator`,
subject, audience `btse-v1`, scopes, expiry, and an operator flag.
Revocation (`tokens revoke`) tombstones the record: a revoked token
refuses `AUTH_REVOKED`, an expired one `AUTH_EXPIRED`, an unknown or
mismatched one `AUTH_INVALID`, a missing one `AUTH_REQUIRED`, and a
non-operator token at an operator operation `OPERATOR_REQUIRED`.
Secrets never appear in argv, env, logs, or git. This is a local
credential mechanism for testing the contract — **not** HLIB
integration, which is NOT_RUN and externally owned.

Auth failures and operator denials are appended to
`<root>/access-audit.jsonl` (time, op, subject/token_id, outcome code;
never a secret). The library's own audit covers everything that
reached it with a principal.

## Capabilities

The `capabilities` reply is written so an agent that reads nothing
else can use the service correctly: engine (`fake`), transport
(`unix-local`), wire format and bounds, the scopes the *presented*
token holds and whether it is an operator token, the operation/scope
map, every evidence level with its meaning — including that
`EMPTY_SAMPLE` is a one-vantage sample and **not** evidence of global
absence — a pointer to the error table, and the honest `not_run`
list (real engine, live vantage/traffic, DHT discovery via the
session API, remote/shared access, HLIB, web/AT, native, acceptance).

## Errors

`btse_access/errors.json` is the machine-readable error table
(`btse-error-table/v1`): every frozen S0 refusal code plus the
access-layer codes, each with a meaning and the condition that
unblocks it. Every wire refusal carries that unblock text, so a
caller can decide to fix, wait, or stop without string matching.

## Reference client and smoke

`btse_access/client.py` is a standard-library reference client with
one method per operation; refusals raise `AccessError` with the
server's code/reason/message/unblock. The scripted smoke —

```sh
python3 -m btse_access smoke --workdir /tmp/btse-smoke
```

— starts the real server as a subprocess, issues real tokens, and
drives admit → operator run_next → read → admit + cancel → audit,
plus the operator-gate and cross-principal refusals. Exit 0 is PASS.

## Running the server

```sh
cd s1access   # sibling ../s1 (and ../s0) must exist, or set PYTHONPATH
python3 -m btse_access tokens issue --tokens-dir /path/tokens \
  --out /path/alice.json --subject alice \
  --scopes observe,acquire,read,cancel
python3 -m btse_access serve --root /path/store \
  --socket /path/run/btse.sock --tokens-dir /path/tokens --engine fake
python3 -m btse_access call --socket /path/run/btse.sock \
  --token /path/alice.json --op capabilities
python3 -m unittest discover -s tests -t .
```

The server installs the same labelled synthetic vantage and builtin
synthetic descriptors as the S1 CLI; only synthetic-descriptor
infohashes are admissible, exactly as in S1.

## Real engine: the libtorrent adapter (Batch 2)

`python3 -m btse_access serve ... --engine libtorrent
--engine-config bindings.json` puts `btse_access/libtorrent_engine.py`
behind the same socket: a real libtorrent session per observe task,
in the protected configuration proven by the S2 spike's Stage C run
(read-only DHT — no announce, no store, no payload; incoming TCP
off; `upload_mode` + `default_dont_download` probe torrent; DHT
discovery through the session `dht_get_peers` alert path with
callable-aware extraction; BEP9 metadata whose SHA-1 must equal the
fixture torrent infohash). The config maps each synthetic
descriptor-derived infohash to its generated fixture torrent
(`torrent_infohash` + namespace-local loopback `dht_nodes`); the
adapter contacts loopback endpoints only and fails closed on an
unbound task. Admission policy is untouched: unregistered infohashes
are refused before the engine runs. With this engine selected,
`capabilities` reports engine `libtorrent` and a `not_run` list that
no longer names the real engine or the DHT alert path. Local unit
tests stub the libtorrent module (no libtorrent needed); the
real-engine proof is the public GHA end-to-end run.

## Residuals / NOT_RUN

Everything above L0 remains NOT_RUN with the fake/refusing engines:
live vantage or traffic, remote/shared access, HLIB integration,
web/AT surfaces, packaging, native work, acceptance. (With
`--engine libtorrent`, DHT discovery via the session API and BEP9
metadata run for operator-bound synthetic fixtures only — proven at
packet tier in an isolated namespace by the public GHA end-to-end
run, never against real infohashes or the public DHT.) Named residuals:
principals are only as strong as the local token files (same-UID
callers are out of scope, as in S1); the access audit JSONL grows
without rotation (with S1's M2 audit-growth residual); token records
are files an operator manages by hand — no issuance audit beyond the
filesystem; a server killed mid-dispatch leaves the task to the S0/S1
crash semantics (stranded RUNNING recovers as UNKNOWN, never
auto-retried), which the Stage B tests exercise at the service
boundary, not by SIGKILL of the server process.
