# R63 — operation-level events, heartbeats, and causal diagnosis

**Scope: direct public GitHub Actions RDT&E, synthetic data only. This is an
executable hosted implementation and a native-integration contract, not native
TrueNAS admission, a new dispatcher, or an O&M production rollout.**

## What the actual implementation does

- A durable **work** is identified by \`work_id\`; each bounded incarnation
  uses its own \`attempt_id\`, while related producers retain a \`trace_id\`
  and exact \`manifest_sha256\`. Each producer writes one unique, append-only
  JSON Lines file with \`producer_id\`, per-producer sequence, UTC and
  monotonic-since-start time, prior SHA-256, event SHA-256, step, phase,
  severity, code, scope and terminal verdict. Event hashes are
  **tamper-evident checksums, not trusted signatures or authority evidence**.
- A source-safe entrypoint emits \`admission\` → \`dispatch\` → \`execution\` →
  \`reconciliation\` transitions and terminal outcomes. Actual hosted Go
  local ingress and real loopback read-only provider RPC calls emit separate,
  verified streams with a digest-bound causal handoff. Different actors own
  independent event streams; a separate validator joins the evidence.
- LRO heartbeats are emitted on a separate thread even when a step is blocked.
  Every heartbeat records **time since last reported progress**, not a
  fabricated claim of advancement. An independent observer distinguishes
  \`LIVE_AND_PROGRESSING\`, \`LIVE_BUT_STALLED\`, \`HEARTBEAT_LOST\`, and
  \`TERMINAL_*\`. A genuine process death may leave no terminal, which is an
  explicit validation refusal, not success.
- Configurable and auditable: \`verbosity\` = trace/debug/info/warn/error,
  \`heartbeat_ms\` = 50..300000, \`log_every_n\` and \`progress_every_n\`
  = 1..10000, and \`stall_after_ms\` >= 2 × heartbeat interval. The
  \`Settings\` API supports in-process \`reconfigure\`; config revisions become
  mandatory events. Required phase changes, errors, terminal verdicts and
  heartbeats **never depend on debug verbosity or sampling**.
- Fails closed for malformed identities, timestamps/sequence drift, broken
  per-producer hash chains, duplicate events, cross-component manifest or
  causal-parent mismatch, unauthorized scope claims, missing terminal records,
  and invalid diagnostic configuration. Arbitrary secret-bearing messages
  and unbounded free-form metadata are not accepted as event details.
- A bounded, owned JSONL stream is the source of truth for event projection.
  Separate terminal, browser/WebUI, CLI and agent views should derive from
  this same versioned schema. Human UI and translations (EN/DE/TH) must
  **not** create separate authority or silently recode event states.

## Run locally or on direct standard public GHA

From the repository root:

\`\`\`sh
python3 -m unittest -v rdte.r63.test_lifecycle
python3 -m unittest -v rdte.r63.test_operate
python3 -m rdte.r63.demo --out /absolute/path/new-events.jsonl \
  --verbosity debug --heartbeat-ms 250 --log-every-n 2 \
  --progress-every-n 1 --stall-after-ms 1000 \
  --fixture-delay-ms 750
\`\`\`

The operating adapter runs the actual R62 Go ingester on owned generated
bytes, independently checks its SHA/manifest/attempt-bound receipt, and
instruments the R62 provider's four read-only loopback calls. Tests exercise
positive/negative cases, queued heartbeats while idle, failed child,
stale provider job, and cross-component trace reconciliation.

**No background daemon, opaque scheduler, arbitrary command runner,
external provider acquisition, private config, live guest mutation, release,
or coordinator authority is introduced.** Synthetic hosted FIXTURE_ALLOWED is
not the native admission decision. \`native_authority\` remains
\`NOT_ADMITTED\` on every emitted record.

## Native O&M integration gates (not yet implemented)

At each existing boundary, the owner (intake, dispatcher, Foundry runtime,
product worker, and reconciler) must emit **its own** producer stream with
the same work/trace/attempt/manifest identities plus a verified causal
handoff. Do not have a product claim events for the coordinator. Required
native qualification includes: registered provider and bounded guest-local
ingress; true native Apps/dataset/job/platform witnesses; backend
heartbeats independent of the UI; monotonic-clock-aware freshness and
clock skew; cancellation/restart/reconciliation; retention and redaction;
alert severity/rate budgets; secure event custody; and real CLI/agent/WebUI
read-only status parity. The current public loopback adapter is **not**
TrueNAS middleware DDP/WebSocket. Real heartbeat delivery, partition
tolerance, supervisor timeouts, upgrade continuity and native independent
collector signatures remain **UNKNOWN**.

Standard observability/export adapters (e.g. OpenTelemetry Logs/Traces
and CloudEvents event envelopes) may project this scoped contract once the
owning system's interfaces and provenance requirements are reviewed; they
are not silently made a second state machine or admission service.

DLE: private BTSE controller #1; native provider request
https://github.com/SemperSupra/agent-dispatch-private/issues/987 remains
HELD with original FIFO/source/candidate, and Foundry #364 retains native
lifecycle ownership. Public source-safe screening runs directly on
free-tier public GitHub Actions without Agent Dispatch.
