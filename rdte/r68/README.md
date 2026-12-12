# R68 — explicit generated-only successor, no automatic retry

**Classification:** source-safe public hosted RDT&E. No native TrueNAS admission, real HLIB grant, actual provider identity, permitted SupraGateway egress, live DHT or production scheduler.

## Existing authority

Continue from **exact R67 stable checkpoint**
\`225ce08a83024af4d7d2b3f806b39921fb8be60a\`,
which qualifies a real full local-peer 2,107,384-byte/129-piece BitTorrent
transfer, existing Go R26 task.Store durable VERIFIED and original
Foundry #352 event/journal source pin. R68 does **not** create another
torrent protocol, scheduler, telemetry authority or native provider.

The R26 state machine deliberately makes \`UNKNOWN\` sticky following
\`RecoverExclusive\`: reopening a task after a worker crash is never
implicitly allowed.

## Bounded successor experiment

A disposable worker begins acquiring a generated three-file torrent from
controlled loopback peers (only \`lo\`, empty network route). It emits an
owned kill-point after actually observing one or two of 129 pieces.
Its owning test sends SIGKILL and independently reopens the existing
R26 journal: old attempt is \`UNKNOWN\`, no staged file exists, and old
\`Claim\`/\`Finish\` refuse.

A **separate generated-only** fixture signer uses Go standard-library
Ed25519 with an ephemeral private key never written to disk. It signs
canonical, short-lived, exact attempt/manifest/retirement-bound bytes.
The recovery consumer verifies exact signature, expiry, prior state,
manifest, attempt, witness hash and absence of old staged output.
Only then may it call the existing R66 \`prepare\` for the **deterministic
new request ID** \`prior-r<attempt>\`. It never requeues the old \`UNKNOWN\`
task, claims the successor, executes any peer acquisition itself, or issues
a native grant. Another explicit guarded call must claim the successor,
and an independent verified full download can then reach its own
new R26 \`VERIFIED\` state.

This proves a control boundary for an **explicit new synthetic request**;
it does *not* authenticate the witness's physical origin, adjudicate
native previous effects, prove cleanup of external processes or
authorize any actual HLIB/provider operation. A fixture's possession
of its own test key is never production trust.

## Independent qualification batches

1. **Actual held/crashed/generated successor:** native distro libtorrent
   TCP, real partial piece receipt, SIGKILL before staging, R26 UNKNOWN,
   signed synthetic new request, independent full replacement transfer and
   independently reopened new VERIFIED task. Free-tier standard public
   ubuntu-24.04 runner; disposable network namespace with only loopback.
2. **Adversarial refusal controls:** no successor while prior RUNNING,
   expired/wrong attempt, changed signature, foreign public key, changed
   retirement bytes, residual stage; no unauthorized mutations. No
   external network required.

CI: \`.github/workflows/r68-signed-successor.yml\`. Both jobs use
read-only checkout, finite budgets and temporary generated-only evidence.
No private source, user data or paid/private CI minutes.

## Read-only operator / automation status (independent batch)

\`rdte/r68/status.py\` is a bounded **read-only projection** over a
separately reopened R26 Go journal \`status\` receipt and the canonical
original Foundry #352 historical event journal. It requires an **external
exact tail-anchor file**; it rejects a stale/tampered archive, foreign
work/attempt or changed R26 task identity. A task-journal digest is checked
before and after the two readbacks to detect observed concurrent drift;
this is **not** a cross-system atomic transaction or a live authenticated
API. Running R66 \`status\` may create/acquire its existing owner lock file,
but the task journal data and Foundry event custody are not mutated.

This uses one canonical JSON status object for automation and agents; a
text projection uses the same fields for terminal users, with stable typed
states and conservative UNKNOWN/suspect outcomes. Historical/replayed
worker heartbeats are **not fresh worker health**, regardless of whether
the old worker reported completion. No authorization or retry decision
can come from this view. The third independent public GHA job runs
normal and optimized coverage of UNKNOWN, source/anchor tamper,
wrong request/attempt, origin drift, deterministic JSON/text parity,
and no task/event-journal mutations.

**Not yet qualified:** authenticated live API/MCP, WebUI/browser/a11y,
EN/DE/TH projection parity, cross-system transactional snapshots and
native TrueNAS effect status. These remain explicit acceptance work.

## Still HELD

True HLIB signed/authenticated policy binding, actual independent
resource/worker-retirement and origin proof, authorized cross-attempt
reconciliation after ambiguous effects, permitted gateway, real native
TrueNAS Apps F0–F5 and release gates are **UNKNOWN/NOT ACCEPTED**.
The existing [shared native request #987](https://github.com/SemperSupra/agent-dispatch-private/issues/987)
remains HELD with original FIFO/R51 source. No bulk PR/branch closure.

Owner DLE: [BTSE-private #1](https://github.com/mark-e-deyoung/BTSE-private/issues/1).
Semantic evidence proposals: [CPE #486](https://github.com/mark-e-deyoung/concept-policy-engine-private/issues/486),
unpromoted. R67 remains the last stable source until **R68 exact-head
GHA and artifact readback** pass and the DLE accepts a new checkpoint.
