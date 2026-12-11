# R60 — read-only native provider source gate

**Status:** source-only RDT&E, not native execution or BTSE acceptance.

## Purpose

This is a minimal, non-actuating consumer preflight on the critical path to a
bounded, registered BTSE native TrueNAS test. It reads an **exact public**
Agent Dispatch source commit, checks the existing target/provider registry and
existing probe executor without executing or importing it, and emits one
machine-readable hold report.

The examined upstream commit is
`b82f998abb2596e99b2ab5f8cdca22d53ec84c3f`. It includes exactly six
registered probe providers and six executor bindings; none is `btse-t6`.
The target `25.10.7` is present with middleware commit
`8ede398839710e56893d88ce85088139d8fab18e` and profile blob
`1320cc849a9cc1e7ff6bd78989fc0e4708397248`.
This establishes a **source-backed registration/dispatch gap**, not a
conclusion about current live admission or an immutable policy.

The selected historical candidate is R51 artifact `16503231250` at source
`13f4591386148c39e1df92b728f45ff696c4371e`, with the separately
qualified R56 closed-Docker transport projection. The report retains exact
declared candidate identities, but **does not retrieve or rehash those archive
bytes**. It must not be used to replace the original candidate or queue FIFO.

## Use

Run against a locally checked-out **public** upstream repository at the exact
pinned commit (all three file blob IDs are independently checked):

```sh
python3 rdte/r60/provider_source_gate.py \
  --public-ad-root ./public-upstream \
  --out ./r60-report.json

python3 rdte/r60/test_provider_source_gate.py \
  --public-ad-root ./public-upstream
```

All names use portable ASCII lowercase with hyphen or underscore separators,
without spaces, to work across Windows, Linux and macOS. No GitHub token,
private source, native guest, service, network traffic, shell injection or
additional Python package is required by these scripts.

The JSON output is the canonical status for humans, automation and agents.
Stable gate identifiers, finite refusal codes, explicit unknowns and
`apply_authorized=false` make it suitable for existing CLI/terminal/GUI
projections. It is intentionally not a new identity, provider, scheduler,
lifecycle manager, observer registry or authorization interface. Localized
presentation should reuse the existing BTSE R59 three-audience projection
pattern rather than forking operational semantics.

## Required next independent evidence

1. **Foundry/product:** reviewed bounded native control and guest-local
   transport, fixed candidate/source identity, a registered product-specific
   provider and a source-backed adapter. Registry-only edits or adding a
   Python dispatch key cannot prove this.
2. **Existing batch coordinator:** original request, frozen immutable
   manifest, exclusive claim, exact compatible target and resource budget,
   independent approved provider/transport, explicit admission.
3. **Independent native witnesses:** same-attempt native Apps lifecycle,
   effective isolation, owned-storage identity/retained bytes, independent
   cleanup and platform/resource health. Distinguish missing, contradictory,
   unsuccessful and unexecuted evidence.
4. **Consumer contract:** hold until actual admitted native evidence; hosted
   Docker replay, fixture IDs, green CI, static web views and source-map matches
   are not native/production proof.

R60's two standard public-GHA jobs exercise only static pinned-source preflight
and generated negative controls. They do not consume private hosted minutes,
launch a heavy TrueNAS VM, register a provider, inject an archive, mutate a
live site, contact a BitTorrent peer/provider, authorize acquisition, merge
into main or release BTSE.

## Qualification

The preflight's expected success outcome is
`HELD_SOURCE_REVIEW_ONLY`, *not* READY. A changed upstream blob fails the
pinned read with `SOURCE_PIN_MISMATCH` and requires explicit source review;
it must not silently alter or upgrade a dispatch contract. CLI exit `0`
means only that the expected historical held state was reproduced; exit `2`
means invalid/drifted source or a refused overwrite. Neither exits with
native acceptance. Artifacts expire; the private controller should retain
material evidence and references before expiry.
