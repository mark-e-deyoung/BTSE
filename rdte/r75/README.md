# R75 durable admission/dispatch and controller-death — candidate

Generated-only hosted screening, no real provider or native authority.
Existing R26 task state remains authoritative; R75 persists immutable
enrollment and original admission receipt, no second state machine.
CLI admits explicitly, reads status, dispatches one named task or drains
one bounded two-task wave, and performs explicit recovery. Separate process
admission and dispatch bind original admission bytes into Foundry events;
no re-grant on dispatch. Duplicate admission returns existing state,
conflicting source refused, terminal and UNKNOWN never requeued.

Linux owned root lease uses one file descriptor/open file description
inherited by actual worker; close only, no explicit unlock. Root lease
blocks concurrent replacement while a surviving cooperating worker holds it.
An actual test stops the exact child pidfd, kills the controller, refuses
replacement/recovery while child survives, resumes and witnesses pidfd
retirement, then explicit R26 recovery to UNKNOWN. Retain the original
unanchored journal; never manufacture a historical anchor or fresh pulse.
This is not general descendant retirement, race-resistant same-UID custody,
native effect or a long-lived production daemon. Crash before enrollment or
worker binding fully persists may require owner reconciliation; fail closed.

Two independent direct public standard GHA jobs, one routine admission/
dispatch/restart, one actual controller death/retirement; full R72 regression
re-enabled on this exact branch. No external routes, credentials, private
data, native deployment, public main merge, or production release.
