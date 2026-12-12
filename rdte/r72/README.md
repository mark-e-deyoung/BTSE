# R72 bounded actual workload lifecycle — candidate

Owner acceptance objective: routine admission, dispatch, execution and
resolution. This is a finite **generated-only hosted** screening of that
objective, not a persistent production scheduler or native admission.

Four fixed generated tasks in two waves, at most two concurrent actual
child processes. Existing Go R26 durable journal owns prepare/claim/finish/
cancel/recover-exclusive; no duplicate task state. Existing R65 real
libtorrent loopback and exact Foundry #352 event source reused. Every worker
emits its own canonical event stream and cooperative cadence from its
actual process/poll loop, separate from progress; the parent observes and
persists original bytes, cannot synthesize worker heartbeat. Separate
work/attempt/context, exact candidate source SHA. Original R68 read-only
snapshot reopens independent Go state and historical Foundry custody;
prior source defaults preserved for older consumers.

Two complete generated payloads independently verified; SIGKILL after
actual bounded partial piece progress -> UNKNOWN, no retry; explicit
cancellation fence then child SIGTERM -> CANCELLED. Retire only the owned
child, require no partial staging, deny duplicate claim and repeat
admission/dispatch. Four fresh-process readbacks and retained source/event
receipts. Configurable 1–5s hosted heartbeat and log level; no live tuning
grant. Parent death and restart of dispatch ownership, absolute deadlines,
durable multi-task enrollment, actual HLIB/provider/native authority,
remote API/MCP/WebUI and long-running soak remain separately unqualified.
Source-safe fixtures only; no external routes, providers or real content.
No production release or main merge.
First qualification run 49019209234: guard/regression PASS; real lane
failed CHILD_COMPLETION_OR_CADENCE. The entire first wave completed in
less than one second, so rate limiting did not establish a periodic pulse
window. Corrected by explicitly marking a controlled pre-peer waiting
phase in the actual child, requiring multiple worker-owned pulses with
no progress digest before any transfer. No artificial progress or
claim of measured network stall. Preserve original journals on failure.
