# R64 — consume the canonical Foundry operation-event producer/receiver

**Status:** source-safe public hosted RDT&E, not a native provider, admission
grant, event server, alternate dispatcher, production release or migration of
Foundry's authoritative observation contract.

This increment **does not copy** the Foundry implementation. Instead, it
checks out the exact public [Foundry corrected receiver
#347](https://github.com/SemperSupra/truenas-app-foundry/pull/347)
source commit \`e9bdcb8daa5317aa582361f07d15c219c0bb15b5\`, verifies
the Git blob identities of the common producer
(\`0abd31b6a6fb0f3264ab7eba1f324b83f190ce48\`) and receiver
(\`ee7dcd82d43df535dd209ec32ae4def757486aa6\`), and imports
both as the *only* producer and read-only Trace receiver.

The [Foundry O&M authority](https://github.com/SemperSupra/truenas-app-foundry-private/issues/385)
owns semantic event/heartbeat contracts and their native acceptance. Agent
Dispatch owns actual admission, claim, assignment, native job identities and
resource budgets. BTSE owns the product's local observations and acquisitions.
CPE [research intake #486](https://github.com/mark-e-deyoung/concept-policy-engine-private/issues/486)
owns candidate semantic mappings, not actual execution permissions.

## Independent qualification batches

**A — hosted end-to-end:** A Python controller emits four separate source-pinned
Foundry producer spans: synthetic host-screening control; independent
*observer* monitoring the actual R62 Go ingester subprocess and checking
its exact digest/manifest/attempt-bound retained bytes; actual R62
read-only loopback provider worker using the existing four bounded RPC
methods; and a read-only reconciliation/validator span. W3C-style opaque
operation, attempt, trace, span, parent, incarnation, clock, source and
target identities are bound across these producer streams, but the
synthetic assignment ID is **not** an Agent Dispatch assignment or lease.
Actual worker pulse is emitted only after the provider's own read-only RPC
calls return; observer pulses are not worker pulses. Receiver-local
ingest/replay and freshness semantics are owned by Foundry.

**B — replay/security DOE:** Separately run source-pinned Foundry producer
and receiver against loss, reordering, duplicate/replayed observations,
clock-separated stale worker, role-spoof, pending-overwrite, mutable policy
projection, nonfinite/malformed data, sink failure, manifest/attempt
drift and suppressed noncritical diagnostics. Mandatory evidence and
terminal events must remain emitted when optional diagnostics are suppressed.
A replay or duplicate cannot renew liveness or authorize a retry.

## Execution

Directly using a standard **public/free-tier GitHub Actions** runner, no
Agent Dispatch invocation. Read-only checkout of the exact Foundry public
commit; pinned checkout of the exact BTSE candidate. Two independent
jobs produce separate evidence directories and finite seven-day artifacts.

Local-source execution on a checked out BTSE worktree and exact public
Foundry #347 checkout, using Python 3.12+ and Go:

\`\`\`sh
python3 rdte/r64/test_foundry_bridge.py \
    --foundry-root /absolute/path/to/exact/foundry-checkout
python3 rdte/r64/test_receiver_faults.py \
    --foundry-root /absolute/path/to/exact/foundry-checkout
\`\`\`

All test fixtures are synthetic and loopback; **no native TrueNAS
WebSocket/DDP, imported OCI archive, actual native Apps/dataset/job,
HLIB grant, SupraGateway egress, real swarm/peer traffic, or actual
guest-local transport is exercised**. A hosted synthetic
\`admission=accepted\` event is not the native coordinator's verdict.
Foundry receiver reports \`origin_attested=false\`,
\`effects_verified=false\`, \`admission_inferred=false\`,
\`retry_authorized=false\`. A successful hosted trace cannot override
these. A provider-reported \`worker_heartbeat\` reflects only the hosted
Python provider process performing its test RPC; it is **not** proof that
remote TrueNAS or a deployed BTSE worker is alive.

Three audiences consume the same canonical JSON projection. Future
read-only CLI/UI/MCP watch and EN/DE/TH locale projections must use
the owning Foundry Trace receiver, not an independently maintained
ledger/authority. Any authenticated native provenance, live stream
transport, durable replay cursor/retention, authorization/permission
and production release are separate acceptance steps.

Owning product DLE: [BTSE-private #1](https://github.com/mark-e-deyoung/BTSE-private/issues/1).
Native shared queue: [Agent Dispatch #987](https://github.com/SemperSupra/agent-dispatch-private/issues/987)
still **HELD** with unchanged R51 fixture and FIFO; do not launch or
reorder a guest. CPE research-only cross-evidence:
[Foundry #486](https://github.com/mark-e-deyoung/concept-policy-engine-private/issues/486).
