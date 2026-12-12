# R62 — direct public-GHA transport and provider contract tests

**Source-safe experimental implementation; not a native TrueNAS probe, provider registration, or authorization.**

This increment removes Agent Dispatch from the *public screening* critical path by
running two independent, free-tier standard GitHub Actions jobs:

1. `ingress/`: an actual Go executable that copies **only exact SHA-256-pinned
   local synthetic bytes and binds a synthetic manifest SHA-256 to the receipt** to a pre-existing, owned absolute workspace. It
   produces attempt-scoped content and a structured receipt; independent readback,
   concurrent replay and corruption refusal are tested. Verify-only is non-mutating and fails on missing state; symlinked workspace ancestors
   are refused. It never unpacks/loads archives, launches a guest or acquires external data. All receipts explicitly
   say `HOSTED_FIXTURE_ONLY`, `native_executed=false`, and `apply_authorized=false`.
2. `provider_witness.py`: a read-only observation-oracle executable. Its
   stdlib loopback JSON-RPC endpoint is a **test double**, not TrueNAS
   middleware's actual DDP/WebSocket transport. It exercises four read-only
   method contracts also used by existing native probes: `system.version`,
   `app.query`, `filesystem.stat` and `core.get_jobs`. It refuses wrong
   version, stale attempts, foreign image identity, app/dataset residue,
   duplicate JSON, redirects, oversized responses and non-loopback endpoints.
   It leaves native platform-health, source/delivery/observer freshness and
   actual native receipts UNKNOWN.

Execute without any external dependencies, from any working directory:
```sh
(cd rdte/r62/ingress && GOTOOLCHAIN=local go test -race -v -count=1 ./...)
python3 -m unittest -v rdte/r62/test_provider_witness.py
(cd rdte/r62/ingress && go run . --help)
python3 rdte/r62/provider_witness.py --help
```

**Authority boundaries:** Public fixture screening is permitted directly on
public standard GHA; it neither claims nor consumes native TrueNAS authority.
The existing product request
[BTSE #987](https://github.com/SemperSupra/agent-dispatch-private/issues/987)
remains HELD with original candidate and FIFO. Registering a production probe,
transporting bytes into a guest, acquiring actual native runtime/storage/cleanup
witnesses, HLIB grants and gateway egress all remain separately gated. Never
copy private source, credentials, site or provider data here.

**Stages and limitations:** Go tests exercise actual host file ingress but not
guest-local transport or OCI import; Python tests exercise actual loopback
socket requests and read-only state expectations but not TrueNAS native wire
compatibility. These are executable **product preparation** and defect
screening, not positive native qualification or release evidence.

**Follow-up integration:** Have the appropriate native/provider owner review
the existing registered-probe and transport interfaces before an adapter is
added to them. Do not copy/mutate the Agent Dispatch provider registry or
invent a competing lifecycle manager. Independent source, attempt, transport,
runtime, storage, cleanup and health witnesses must share the same governed
manifest identity without self-attestation substituting for authority.

Report discovery for humans/automation/agents uses these same CLI entrypoints,
stable JSON fields and refusal codes. Localized UI (EN/DE/TH) may project
the canonical result without changing classifications.
