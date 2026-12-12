# R69 bounded reconciliation baton — public metadata and durable resume

The **private BTSE active controller #1** owns actual decisions. This
public document is a source-safe, reproduceable *audit handoff*, not a
release order, native admission receipt or private worktree inspection.

## Exact last accepted state on entry

- Stable R68 source checkpoint
  \`checkpoint/r68-hosted-successor-and-status-20261212\` =
  \`ad4f90d383abde57c835efeed2f6708fffef13df\`.
  [R68 PR #71](https://github.com/mark-e-deyoung/BTSE/pull/71)
  remains **DRAFT, OPEN, UNMERGED**.
- Previous R67 \`225ce08a83024af4d7d2b3f806b39921fb8be60a\`,
  R66 \`fc34b965751feb89770ec9971a6864f51d8e4567\`,
  R65 \`32a352b2db142e11f91f5579694e11c96f392cc9\`.
  Functional lineage is documented in its own hosted GHA/source receipts.
- Separate hosted source donor path R62
  \`b0edbe250597100b1e94a0d92a6eeae02bbb539f\`
  → R63 \`c1d9679797282fd2723be6a9d890142cd251a9f0\`
  → R64 \`d225fc52e1a0fe77df387a02dfefbbd3d063daa9\`.
  These are **not** to be indiscriminately merged onto the functional
  lineage; Foundry canonical producer/receiver/journal is already imported
  and blob-pinned in R67.
- Public \`main\` source
  \`ba84388db44ef72b1ac987789c57784cd4b60ec3\`,
  with no accepted product release. No current live native BTSE admission
  or independent TrueNAS runtime/retirement proof.
- On entry: **71 public open PRs**, 60 \`rdte/\` branch names,
  two \`checkpoint/\` branch names, no \`integration/\` branches.
  This was a tool-observed finite snapshot, not a local worktree census.
  New PR/branches will change those counts and must be captured afresh.

## R69 triage / source execution gates

| Surface | Inspection | Conservative disposition |
|---|---|---|
| Public PR graph | Live GitHub source REST: all open heads/bases/draft status | Preserve exact evidence stacks; fail on pinned drift |
| Public branches | Complete bounded paginated refs and checkout ancestry | Do not delete PR-less branches automatically |
| Public issues | Read-only open non-PR issue count and own controller refs | Reconcile only; do not close private owner issues |
| R65–R68 functional | Exact source heads/base graph/last verified GHA | Keep last qualified R68 and new R69 isolated |
| R62–R64 observability | Independent source heads and Foundry composition | Preserve as donors, do not mass merge |
| Native/Foundry custody | Issue #987 HELD and Foundry native owner | Do not launch, promote or replace coordinator |
| Local worktrees | GitHub cannot read sovereign or desktop checkout state | UNKNOWN; only ephemeral runner checkout may be counted |
| CPE semantics | Existing research intake #486 | Candidate mapping; no new concept ID or policy |
| Release/main | Exact main SHA; no accepted native effect or HLIB grant | HOLD / do not merge to main |

The \`rdte/r69/reconcile.py\` validator and
\`rdte/r69/authority.json\` provide a
\`Durable–Legible–Executable\` machine check with explicit refusal codes.
A **source SHA/name** and **trusted, independently admitted authority** are
not interchangeable. Job runner telemetry proves neither private local
worktree cleanliness nor actual product release.

## Work items after an accepted R69 hosted source check

1. Reconcile this cycle's **original live public snapshot**, source and
   GHA artifacts in private controller #1, with exact
   GitHub ref plus finite SHA/CRC and false-acceptance tests.
2. Keep the final R69 draft/branch isolated and create a
   nonmoving-by-convention source checkpoint only at exact accepted head;
   older R68 remains readable.
3. Next actual product work should prioritize **externally trusted HLIB
   source/retirement authority**, **bounded multi-task live service**,
   and **authentic native TrueNAS/Foundry/SupraGateway qualification**,
   not more source-only paperwork once the graph is stable.
4. Do not silently close old PRs/branches: DLE-to-public provenance and
   downstream consumption must be attested. If an owner later authorizes
   a closure/merge cohort, execute it as a bounded independent workcell,
   with source equivalence proof, review/acceptance ledger and revert plan.

**No background execution is implied.** Re-run source-gated Actions on a
new exact branch head and reconcile in the same execution turn as changes
are made. Exact live audit data is held in the ephemeral public Actions
artifact; the private controller points to it. Do not export private issue
bodies, credentials, site identifiers or live swarm traffic in public CI.
