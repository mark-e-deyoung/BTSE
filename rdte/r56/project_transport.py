"""Project the one verified R51 public fixture into exact closed transport views.

Adapt the reviewed Foundry #321 projection pattern (public donor commit
462a88a552ea86ea7505d185525c692fc1e9a888). Reuse the R53 product verifier.
No extraction, image execution, registry push, native transport or admission.
"""
import argparse
import io
import json
from pathlib import Path
import tarfile

import verify_capsule as v

DIRS = {"blobs", "blobs/sha256"}
OCI = {"index.json", "oci-layout"} | {v.path_of(x) for x in (v.IMAGE, v.LAYER, v.OCI_MANIFEST)}
DOCKER = OCI | {"manifest.json"}
ORIGINAL = DOCKER | {"repositories", v.path_of(v.LEGACY)}
VIEWS = {"strict_oci": OCI, "closed_docker": DOCKER}
EXPECTED = {
    "strict_oci": "20ef7fe82cb9a4a2025a7efaf11f3b92689c0445f285e53e465894193d230cb2",
    "closed_docker": "d950cd6210b22c41a0483c45daff402d21cf71015ac6a4ee8123e1a1e94863fc",
}
TAG = "btse-r50:fixture"

def read_files(raw, expected):
    v.require(len(raw) <= v.MAX, "archive size")
    files = {}
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        for member in tar:
            name = member.name
            v.require(name not in seen, "duplicate member")
            seen.add(name)
            if name in DIRS:
                v.require(member.isdir() and member.size == 0, "directory type")
            else:
                v.require(name in expected and member.isfile(), "unexpected member/type")
                v.require(0 <= member.size <= v.MAX, "member bound")
                files[name] = v.read_tar_member(tar, name)
    v.require(seen == DIRS | expected and set(files) == expected, "member inventory")
    return files

def validate_members(files, parent, kind):
    v.require(kind in VIEWS, "unknown view")
    expected = VIEWS[kind]
    v.require(set(files) == expected and set(parent) == ORIGINAL, "closed inventory")
    for key in expected:
        v.require(files[key] == parent[key], "retained bytes changed")
    for identity in (v.IMAGE, v.LAYER, v.OCI_MANIFEST):
        v.require(v.sha(files[v.path_of(identity)]) == identity[7:], "blob identity")
    index = v.parse(files["index.json"])
    manifest = v.parse(files[v.path_of(v.OCI_MANIFEST)])
    config = v.parse(files[v.path_of(v.IMAGE)])
    def descriptor(row, identity, media):
        v.require(row["digest"] == identity and row["size"] == len(files[v.path_of(identity)])
                  and row["mediaType"] == media, "descriptor identity")
    v.require(v.parse(files["oci-layout"]) == {"imageLayoutVersion":"1.0.0"}, "layout")
    v.require(index["schemaVersion"] == manifest["schemaVersion"] == 2 and
              len(index["manifests"]) == len(manifest["layers"]) == 1, "graph shape")
    descriptor(index["manifests"][0], v.OCI_MANIFEST, "application/vnd.oci.image.manifest.v1+json")
    descriptor(manifest["config"], v.IMAGE, "application/vnd.oci.image.config.v1+json")
    descriptor(manifest["layers"][0], v.LAYER, "application/vnd.oci.image.layer.v1.tar")
    v.require(config["rootfs"] == {"type":"layers","diff_ids":[v.LAYER]}, "rootfs identity")
    v.require(config["architecture"] == "amd64" and config["os"] == "linux", "platform")
    v.require(config["config"]["User"] == "10001:10001" and
              config["config"]["Entrypoint"] == ["/usr/local/bin/btse-r42-server"], "config")
    if kind == "closed_docker":
        rows = v.parse(files["manifest.json"])
        v.require(len(rows) == 1, "Docker image count")
        row = rows[0]
        v.require(row["Config"] == v.path_of(v.IMAGE) and row["Layers"] == [v.path_of(v.LAYER)]
                  and row["RepoTags"] == [TAG] and
                  row["LayerSources"] == {v.LAYER:manifest["layers"][0]}, "Docker mapping")

def pack(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(DIRS):
            info = tarfile.TarInfo(name)
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            tar.addfile(info)
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()

def project(raw):
    custody, original, _ = v.verify(raw)
    parent = read_files(original, ORIGINAL)
    outputs = {}
    rows = {}
    for kind, keep in VIEWS.items():
        files = {name:parent[name] for name in keep}
        validate_members(files, parent, kind)
        derived = pack(files)
        v.require(len(derived) == 8028160 and v.sha(derived) == EXPECTED[kind],
                  "deterministic derivative identity")
        validate_members(read_files(derived, keep), parent, kind)
        outputs[kind] = derived
        rows[kind] = {"sha256":v.sha(derived), "bytes":len(derived),
            "retained":{name:v.sha(parent[name]) for name in sorted(keep)},
            "omitted":{name:v.sha(parent[name]) for name in sorted(ORIGINAL-keep)}}
    proof = {"schema":"btse-r56-transport-projection/v1",
             "classification":"PREPARED_NOT_ADMITTED",
             "parent_artifact":16503231250,"parent_source":v.SOURCE,
             "parent_zip_sha256":v.ZIP_SHA,"parent_tar_sha256":v.TAR_SHA,
             "image_id":v.IMAGE,"oci_manifest_digest":v.OCI_MANIFEST,"diff_id":v.LAYER,
             "executable_sha256":custody["executable_sha256"],"views":rows,
             "original_preserved":True,"image_executed":False,
             "native_truenas_executed":False,"registry_published":False,
             "provider_admitted":False,"production_ready":False}
    return outputs, proof, parent

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    v.require(args.archive.stat().st_size <= v.MAX, "parent size")
    raw = args.archive.read_bytes()
    views, receipt, _ = project(raw)
    repeated, repeated_receipt, _ = project(raw)
    v.require(views == repeated and receipt == repeated_receipt, "non-repeatable projection")
    args.out.mkdir(mode=0o700, exist_ok=False)
    for name, data in views.items():
        (args.out/(name+".tar")).write_bytes(data)
    (args.out/"projection.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    v.require(v.sha(args.archive.read_bytes()) == v.ZIP_SHA, "parent changed")
    print(json.dumps(receipt,sort_keys=True))

if __name__ == "__main__":
    main()
