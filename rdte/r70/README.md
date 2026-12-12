# R70 — hosted multi-task read-only Unix operational surface

**Status:** source-safe RDT&E, not a fully operational BTSE service. The
private [BTSE controller #1](https://github.com/mark-e-deyoung/BTSE-private/issues/1)
is DLE authority. Native TrueNAS/Foundry Apps coordinator request #987
remains HELD with original FIFO and admission source.

## Ownership and composition

- **Task state, admission/finish and durable recovery** remain with Go
  R26/R66/R68; R70 does not expose a task-mutation or acquisition endpoint,
  and cannot accept a torrent magnet URL, content, new task, or retry.
- **Operational events/retained historical spans** come from the original,
  exact source-pinned Foundry #352 producer/receiver/journal. R70 calls
  existing R68 \`snapshot()\`; it does not replace Foundry's semantics.
- **Local transport only:** Linux AF_UNIX HTTP bound to an existing
  privately owned mode 0700 temporary directory, socket mode 0600,
  same UID and no TCP listener. A generated-only bearer token is supplied
  in an environment variable for the test. This is **not** an HLIB
  authentication or production secret-control scheme.
- **Fixed enrollment:** at most eight explicitly configured, independent
  task contexts. All state/manifest/stage/journal/anchor paths must be
  absolute, under the private owned root, and cannot traverse symlinks.
  No API request can create a task or select an arbitrary file path.

## Three audience contracts (hosted screening only)

\`GET /healthz\` reports **service/observer-only liveness** with
\`worker_liveness=UNKNOWN\`. \`GET /v1/tasks\` lists permitted IDs but
does not pretend to have refreshed task state. \`GET
/v1/tasks/{id}/status\` returns the **exact same canonical R68 snapshot**
used by the CLI and automation: durable R26 task state plus a previously
trusted Foundry historical tail anchor. It never renews replayed
heartbeats, infers native authorization, or claims atomic live status
across the separate Go and Foundry reads.

All routes require the generated-only local test bearer token. POST,
PUT, PATCH, DELETE, body-bearing GET, unknown paths, source/config
changes and disallowed symlinks fail closed. No task or journal
mutation occurs through the service. Source data is not logged. HTTP
and JSON responses are bounded, cache-disabled and redacted.

Local O&M instrumentation emits structured **service-observer-only**
lifecycle, refused-access, status and configurable heartbeat events.
These are **host-local diagnostics**, *not* canonical Foundry worker
heartbeats and not permission/retry/effect attestations. Supported
verbosity: \`error|info|debug\`. Heartbeat interval: 100–300000 ms.
A real worker pulse must continue to be emitted by the actual worker's
owner, not manufactured by this service.

## Independent qualification batches

1. **Actual hosted functional integration:** use the qualified R67
   real 3-file/129-piece, 2,107,384-byte loopback libtorrent task and
   Go R26 durable VERIFIED, alongside a distinct persisted R26 UNKNOWN
   task with original Foundry worker heartbeat and exact historical
   journal. Start actual Unix status service under \`sudo unshare --net\`
   with **loopback only and empty routes**; request both statuses over
   AF_UNIX, compare JSON to original independent R68 CLI snapshots.
   Reject unauthorized requests/HTTP mutation; check concurrent
   readers, source/anchor drift, heartbeat-origin semantics and owned
   shutdown cleanup.
2. **Offline security/operational control:** a separate standard public
   runner performs malformed config, out-of-root/symlink/permissions,
   missing synthetic gate, weak bearer, secret-less eventing, exact
   Unix socket UID/mode and real subprocess SIGTERM cleanup in
   normal and optimized Python modes. No libtorrent/network use.

CI: \`.github/workflows/r70-multitask-status.yml\`. No paid/private runner
or Agent Dispatch is needed for hosted synthetic screening. Original
source and all receipts are linked back to private DLE after exact-head
verification, not inferred from a green widget.

## Product blockers retained

This is **read-only multi-task operational observation**, not a
fully integrated persistent acquisition daemon, job scheduler, provider,
native trust broker, TrueNAS Apps lifecycle, production dashboard or
authenticated remote API/MCP. Concurrent readbacks are guarded locally
but **not** a cross-system transaction. Private desktop and TrueNAS
worktrees are UNKNOWN. No unreviewed PR closures, mass branch deletions
or merges to \`main\`.

Next critical integration: externally trustworthy HLIB/issuer identity,
actual prior-effect/retirement verification, permitted gateway and
native TrueNAS guest/source/cleanup probes, bounded long-lived worker
dispatch/cancellation, and source-anchored multi-audience live
status/watch. These require original owner authority and evidence,
not a new control plane. CPE research-only #486 accepts hard-negative
and capability evidence, never automatic concept promotion.
