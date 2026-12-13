# R76 — long-lived generated workload service (qualification candidate)

Source-safe isolated Linux loopback RDT&E only. Reuses R26 durable state,
R75 inherited OFD owner lease/enrollment, R72 actual libtorrent worker and
original Foundry #352 event/journal source. One owner holds its lease for
the lifetime of the Unix service. Dynamic generated-only job-NNNN IDs,
8 lifetime enrolled IDs, max 2 active workers. Admission during active
dispatch, no duplicate execution, backlog and exact-source restart.
Existing R75 CLI fixed fixture IDs and existing R72 regression remain.

Private 0700 owned root, mode 0600 AF_UNIX socket btse-r76.sock, local
generated bearer token from BTSE_R76_LOCAL_TOKEN, no TCP listener. PUT
/v1/tasks/job-NNNN with no body admits only the fixed generated fixture.
GET /v1/tasks/job-NNNN/status returns R26 + historical Foundry view.
GET /healthz provides service-only diagnostics and bounded active count.
No caller-supplied path, torrent, URL, credential, mode, native policy or
production authority. No automatic retry of UNKNOWN or stale partial
dispatch evidence. Admission and dispatch are different occurrences.
Service SIGTERM stops new work and waits for bounded owned child work.

Launch with existing generated-only namespace gates plus BTSE_R76_GENERATED_ONLY=1:
python -m rdte.r76.service --root OWNED --foundry EXACT_FOUNDRY --control EXACT_R26 --source EXACT_SHA
Use an HTTP-over-Unix client (e.g. curl --unix-socket) with the generated token.
Qualification workflow: two independent public jobs, actual five workload
transfers with arrivals during execution, restart and no reexecution; separate
bounded inventory, malformed/unauthorized ingress and partial evidence guards.
No external HLIB, dynamic external payload, native TrueNAS, total HTTP
deadline, arbitrary cancellation API, crash-before-binding recovery,
production trust, release, or sustained operational soak claim.
