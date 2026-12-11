# R42 source/image custody and disposable Unix runtime (generated only)

**Safety:** This is a deliberately nonproduction, build-tagged fixture. Its
public test credential is **not a secret**. It must not be used to protect any
real resource. No production service/HLIB adapter, VPN gateway, web port, torrent
peer or provider traffic is built or invoked. The image is never pushed to
a registry; this workstream does not authorize Foundry publication/deployment.

The entrypoint is compiled only with Go tag "btse_generated_fixture" and
requires "BTSE_R42_GENERATED_ONLY=1". Without either prerequisite the fixture
binary is not available or refuses startup. The generated authority implements
the same interfaces as R41, but is not native HLIB credential issuance or trust.

The public GitHub Actions lane compiles the source-safe executable with
CGO disabled, builds a "scratch" OCI image with exact commit revision,
runs it without network or container privileges and with a read-only rootfs,
using only an explicit 0700 owned bind-mount for tasks.json, tasks.lock,
and btse.sock. The process runs as UID/GID 10001, socket permission 0600,
and uses a real separately invoked CLI over the Unix socket. It tests durable
task restart, exact idempotent request, cancellation and credential denial.
It then stops/removes the disposable container, exports the unpushed image,
loads it and compares immutable image ID and source labels.

**Scope boundary:** This is Docker/OCI lifecycle **fixture** evidence, not
native TrueNAS SCALE Apps, the iX official catalog, source-to-registry digest
provenance, F0–F5 complete rollback/ACL management, HLIB credential/provider
revocation, gateway egress controls, or any production acceptance. The
existing Foundry owns real app/native-VM lifecycle. No secrets or private
files are embedded in the image. Report exact source, image ID, metadata
and teardown receipt; do not claim independent registry custody.
