# R66 — real loopback torrent bound to existing R26 durable task journal

This is **hosted generated-only RDT&E**, not a deployable service, HLIB
permission, TrueNAS admission, work scheduler, production identity, or release.

## What is actually exercised

The previous [R65 local-peer qualification](../r65/README.md) already
demonstrated three generated files, 129 pieces and 2,107,384 verified payload
bytes exchanged across actual libtorrent TCP sessions inside one isolated
loopback-only Linux network namespace.

R66 adds an **adapter to the existing Go R26 task.Store** (no fork of that
state machine) with separate CLI subprocess invocations for
\`prepare\`, \`claim\`, \`status\`, \`finish\`, \`cancel\`,
\`rotate\` (synthetic epoch) and \`recover-exclusive\`. Every CLI invocation
reopens the same durable R26 journal, and a narrow nonblocking Linux
file lock provides a single-writer membrane across test processes. The
Go \`finish\` command independently checks the exact generated manifest,
owned staged file inventory, file SHA-256, piece SHA-1, full byte count and
attempt/epoch before invoking R26's existing \`Finish\` method. The
reopened journal must report \`VERIFIED\` with the same full-payload digest.

These are deliberately **fixture-only** grants. The hardcoded synthetic
subject/grant is not an HLIB credential, signed token, authorized
BitTorrent provider, or override of external egress policy.

The second RDT&E cell runs an actual libtorrent worker as an isolated child
process. On a real piece-availability event it writes an owned synthetic
kill-point marker and blocks; the test kills that child with SIGKILL.
\`RecoverExclusive\` must produce \`UNKNOWN\`, not \`VERIFIED\` or
automatically requeue the consumed attempt. Concurrent CLI claims must
produce exactly one winner; symlinked state locks and paths must fail
closed. In-flight cancellation and synthetic grant rotation prohibit
finalizing the old attempt.

## Execute on standard public/free-tier GitHub Actions

\`.github/workflows/r66-real-task-journal.yml\` has two independent
\`ubuntu-24.04\` jobs running actual distro \`python3-libtorrent\`, a
\`CGO_ENABLED=0\` Go control binary and generated fixtures under
\`sudo unshare --net\` (loopback only and empty routes).

For a local disposable Linux namespace, provision installed distro Python
libtorrent and Go, build R26's consumer CLI from the repository root and
run the tests:

\`\`\`sh
GO111MODULE=off GOPROXY=off GOSUMDB=off CGO_ENABLED=0 \
  go build -o /tmp/btse-r66-control ./rdte/r66/control
# Rename or build to the expected executable basename; no admin privileges
# or production credentials are required by the Go bridge itself.
# Within an authorized disposable namespace with loopback only:
BTSE_R66_GENERATED_ONLY=1 BTSE_R66_CONTROL=/tmp/btse-r66-control \
  /usr/bin/python3 -m unittest -v rdte.r66.test_functional_journal
BTSE_R66_GENERATED_ONLY=1 BTSE_R66_CONTROL=/tmp/btse-r66-control \
  /usr/bin/python3 -m unittest -v rdte.r66.test_crash_recovery
\`\`\`

All test-runner filesystem roots are in \`tempfile.TemporaryDirectory\`,
and only generated fixture content can be staged.

## Capability gaps and fail-closed boundaries

- **No real HLIB grant or egress:** the R26 store grant is synthetic,
  local and explicitly untrusted. A product worker must check the
  actual independent authority and permitted gateway before effects,
  including post-submit and post-journal status rechecks.
- **No automatic retry:** R26's \`UNKNOWN\` state after an abrupt
  crash cannot be promoted or requeued by merely seeing a previous
  staged file or a worker heartbeat. A new approved attempt/recovery
  protocol is still an integration design gate.
- **No full product API:** this is a Go CLI bridged to actual hosted
  libtorrent fixture, not a fully integrated persistent BTSE service.
- **No native TrueNAS:** Foundry app materialization, controlled
  archive ingress, registered capsule provider, independent native
  runtime/storage/resource/retirement readback, rollback and site
  authorization remain unqualified. The [shared request
  #987](https://github.com/SemperSupra/agent-dispatch-private/issues/987)
  remains HELD with its original source, FIFO and target.
- **No duplicated telemetry:** use the canonical Foundry operation
  event producer/receiver proven in separate [R64 draft
  #67](https://github.com/mark-e-deyoung/BTSE/pull/67) for later
  serialized integration; do not make a second event authority.
- **No main merge or release:** success of public CI is a hosted
  functional qualification component only.

Owning [BTSE private DLE](https://github.com/mark-e-deyoung/BTSE-private/issues/1)
is authoritative. Conceptual/evidence distinctions can be
research-proposed through the existing CPE [#486](https://github.com/mark-e-deyoung/concept-policy-engine-private/issues/486),
without redefining concept semantics or inferring native effect.
