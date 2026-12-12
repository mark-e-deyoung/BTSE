# R65 — actual full-payload BitTorrent transfer qualification

This is the first **functional BitTorrent acquisition** acceptance increment, not a released BTSE service.

## Goal and scope

Reuses the existing R22–R24/R49 libtorrent evidence and the distro's maintained
`python3-libtorrent` binding rather than implementing a second BitTorrent
protocol. The public GHA job installs this standard package and isolates its
execution in a disposable network namespace containing **only a loopback
interface**. All files and metadata are generated at runtime. There are no
trackers, DHT, UPnP/NAT-PMP, LSD, uTP, external peers, private payloads or
credentials.

The independent real loopback seeder and downloader exercise actual libtorrent
peer-wire TCP transfers of three generated files spanning many pieces. The
downloaded files are checked against the generated source bytes. Only after
completion, an owned staging directory receives independently rehashed files;
every staged file SHA-256, piece SHA-1, inventory and combined size is verified
against the generated manifest.

The case also rejects an undersized byte budget **before opening a network
session**, malformed/traversal paths and duplicate file names, a corrupted stage
file and a deleted staged file. We retain only the synthetic report, manifest
identities and bounded observer progress samples; no actual file/payload is
published. Successful source-safe screening remains
`HOSTED_REAL_LOOPBACK_FULL_PAYLOAD_NOT_PRODUCT`.

## Repeat locally

With the distro Python libtorrent binding installed, run in a disposable
isolated Linux network namespace (do not use a production host network):

```sh
sudo unshare --net bash -c '
  ip link set lo up
  exec /usr/bin/python3 -m unittest -v rdte.r65.test_full_transfer
'
```

The two independent public GHA jobs live in
`.github/workflows/r65-real-local-peer.yml`. There is no Agent Dispatch
dependency for these public synthetic tests. The default positive-case deadline
is 45 seconds. The source inspection and current product authority are in
[BTSE-private #1](https://github.com/mark-e-deyoung/BTSE-private/issues/1).

## What this does not establish

This runs a **test harness**, not the complete BTSE task service. It does not
yet connect the acquired result to the existing Go R26/R41 task journal,
live authorization and revocation boundary, HLIB, a permitted SupraGateway
vantage, Foundry's shared operation-level producer/receiver, resilient process
restart, full CLI/API/WebUI workflows, versioned app packaging, or native
TrueNAS Apps lifecycle and cleanup. The scope also excludes actual magnet/DHT
discovery from the public internet.

Next independent batches must prove one end-to-end logical task across
admission, dispatch, actual file acquisition, independent verification, staging
and reconciliation; inject abrupt crashes and stale/revoked tasks; then qualify
native TrueNAS with the existing HELD #987 queue. No main merge or production
release follows automatically from this result.
