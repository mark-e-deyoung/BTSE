# R79 — dynamic cancellation (candidate)

Hosted generated-only extension to R76/R78. Bodyless authenticated PUT
/v1/tasks/job-NNNN/cancel records an immutable local intent. A clean queued
task may become CANCELLED without dispatch. An active running task returns
202 for accepted intent, not confirmed effect. Its actual supervisor signals
only its own child, waits for retirement, then commits R26 CANCELLED under
the same mutex that serializes VERIFIED completion. Terminal VERIFIED is
not cancellable. Any already-staged bytes are retained, not published.
Repeated intent is idempotent, no automatic retry. On restart a clean QUEUED
intent is resolved before dispatch; partial dispatch evidence or orphaned
RUNNING requires explicit reconciliation. No same-UID attacker defense,
arbitrary process control, native authorization or production release.
Two independent free public jobs: real running/queued cancellation, another
task completes, subsequent admission, restart and immutable evidence;
normal/optimized guards for queued-intent restart and evidence/source drift.
