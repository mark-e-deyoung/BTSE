# R69 — public source-graph reconciliation, replayable hygiene and no-promotion gates

This is **public source-safe repository stewardship**, not a BitTorrent
service deployment, a native authorization gateway, a workload scheduler,
or a branch-deletion/merge robot. BTSE's private
[controller #1](https://github.com/mark-e-deyoung/BTSE-private/issues/1)
is the authoritative work record; GitHub public source and CI artifacts
provide independently replayable supporting evidence.

## Source and execution

Start from last accepted hosted
[checkpoint R68](https://github.com/mark-e-deyoung/BTSE/tree/checkpoint/r68-hosted-successor-and-status-20261212)
at exact \`ad4f90d383abde57c835efeed2f6708fffef13df\`. It qualifies
real loopback BitTorrent R26 task recovery, explicit signed generated-only
successor and read-only Go/Foundry status. **It does not establish real
HLIB/AD/SupraGateway identity, native TrueNAS effects, or production readiness.**

R69 adds two independent direct standard public/free-tier GHA workcells:

1. **Live GitHub census:** only against the exact
   \`mark-e-deyoung/BTSE\` public repository. Use GitHub's built-in ephemeral
   read-only token, no private access, no API writes, and bounded paginated
   REST GETs. Collect exact open PR numbers, public titles, head/base refs,
   SHAs and draft state; all remote branches, and public open *non-PR* issues.
   Compare against the DLE-pinned eight critical PR heads and both hosted
   checkpoint refs; verify the exact main release base and composed
   ancestry. Save the original source-clean JSON snapshot and a separate,
   deterministic JSON/text reconciliation. **Drift is a failed hold**,
   not permission to retarget or merge. Report public PRs, branch candidates,
   base-name ancestry, unpaired branches, and issue counts with conservative
   dispositions. No PR bodies, private account data or API tokens are saved.
2. **Offline adversarial source gate:** stdlib-only synthetic tests in both
   normal and optimized Python for changed pinned refs, missing/retargeted
   bases, forked heads, stale checkpoint, unauthorised draft promotion,
   incomplete PR census, duplicate/malformed JSON, unsafe closure flags,
   public-scope restrictions, output overwrite and unpaired-branch retention.
   No live network, GitHub account or credentials are required.

The hosted workflow's own ephemeral checkout's \`git worktree list\`
establishes only **its own worktree count**, without exporting paths.
It cannot discover the owner's local machines, unmounted desktops,
TrueNAS worktrees, private checkout dirtiness, or private scheduler state.
Those are **UNKNOWN/NOT INSPECTED** and require separate explicitly
authorized source-side observation.

## Reproducible entrypoints

Inside the repository, run offline synthetic tests:

\`\`\`sh
python3 -m unittest -v rdte.r69.test_reconcile
python3 -O -m unittest -v rdte.r69.test_reconcile
\`\`\`

To collect the public live census inside the repo's **public Actions**
runtime, use an ephemeral GitHub Actions token with repository
\`contents: read\`, \`issues: read\` and \`pull-requests: read\`,
while \`GITHUB_REPOSITORY=mark-e-deyoung/BTSE\`:

\`\`\`sh
python3 -m rdte.r69.reconcile --capture \
  --authority "$PWD/rdte/r69/authority.json" \
  --snapshot "$PWD/evidence/live/public-snapshot.json" \
  --out "$PWD/evidence/live/reconciliation.json" \
  --text-out "$PWD/evidence/live/status.txt" \
  --checkout "$PWD"
\`\`\`

Never use a personal access token or copy private issue bodies into a public
artifact. The live census **does not** read or alter GitHub branch protections,
release policies, private DLE contents, closed PR review decisions, native
host data or external policy grants.

## Disposition taxonomy

The validator classifies PRs only for **retention and review**:

- Functional R65–R68 and R69: preserve the exact stacked source chain.
- R62–R64 observability: keep independent donor ancestry; R67 already
  composes shared Foundry's reviewed source rather than bulk-merging.
- Native custody R50–R60: retained, shared TrueNAS queue remains HELD.
- Older RDT&E, multi-vantage and task-control: retained for source
  equivalence review.
- FCDE-labeled source work: keep for owning FCDE DLE reconciliation;
  no ownership transfer inferred.
- PR-less remote branches: **preserve, not automatically delete**.
- Native deployment/production release: **HOLD** pending independent
  HLIB/SupraGateway/TrueNAS admission, effect and retirement evidence.

The validator explicitly returns \`merge_to_main=false\`,
\`close_pr=false\`, \`delete_branch=false\` for every PR and
\`production_ready=false\`. A successful source graph only means
that the present upstream ancestry matches the R68 baseline.
It **cannot grant** owner permission to merge/close, nor is a passing
public GHA equivalent to native TrueNAS admission or a new CPE concept.

## CPE and DLE

No new canonical CPE concepts are needed to distinguish a GitHub branch,
PR request, attempt, operation, evidence source and authoritative accepted
release. These semantic boundaries are proposed to the existing
[CPE research-only #486](https://github.com/mark-e-deyoung/concept-policy-engine-private/issues/486)
with \`concept_id=null\`, not promoted or lexicalized.

After exact-head jobs pass, link the original artifact ZIP SHA-256/CRC,
source, snapshot hashes, live public census counts, and failed-first
diagnostics to [private BTSE #1](https://github.com/mark-e-deyoung/BTSE-private/issues/1),
then create a stable checkpoint branch. Do not update the current
R68 resume pointer until all acceptance evidence is verified.
