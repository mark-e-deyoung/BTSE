"""Verify the one exact public generated-only R51 capsule, without extracting or executing it."""
import argparse
import hashlib
import io
import json
import pathlib
import tarfile
import zipfile

SOURCE = "13f4591386148c39e1df92b728f45ff696c4371e"
ZIP_SHA = "b208b68570bf858bda1214c8223be4595da7c208b8fba663e20ee07c8f3d5664"
TAR_SHA = "42683fcd8b6c507b412a6b3ead430474958446c6e53fe6dbf7f1d3b1c9ebed9c"
IMAGE = "sha256:498074d85c9f050b0551fcc221ccd75f9e5c15855510640ffd2e1bc65ba0973c"
LAYER = "sha256:925849c3d10588bcfd35bcea5925dd583d945f56d3858f34be89f7be128da165"
OCI_MANIFEST = "sha256:eee9aa980fbd26a7185b09ef6ae809aaa9e2de87c5c0a3c2fa08daea18e5e15e"
LEGACY = "sha256:09a93acb0183702cfb6aa03ab8ba9b1c7a8422d0e0f43fe0c70fa0b2e63965cd"
MAX = 16 * 1024 * 1024
LEGACY_ID = "35ef3888f379962283a90c9b45ac3a9d30dc731b452814832dc00fbbabbce7d9"

def require(test, reason):
    if not test:
        raise ValueError(reason)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def unique_object(pairs):
    d = {}
    for key, value in pairs:
        require(key not in d, "duplicate JSON key")
        d[key] = value
    return d

def parse(b):
    return json.loads(b, object_pairs_hook=unique_object)

def path_of(digest):
    require(digest.startswith("sha256:") and len(digest) == 71, "digest format")
    return "blobs/sha256/" + digest[7:]

def read_tar_member(t, name):
    member = t.getmember(name)
    require(member.isfile() and 0 <= member.size <= MAX, "not a bounded regular member")
    f = t.extractfile(member)
    require(f is not None, "missing member bytes")
    return f.read()

def dual_layout_documents(t):
    return {
        "legacy": parse(read_tar_member(t, path_of(LEGACY))),
        "config": parse(read_tar_member(t, path_of(IMAGE))),
        "manifest": parse(read_tar_member(t, path_of(OCI_MANIFEST))),
        "index": parse(read_tar_member(t, "index.json")),
        "docker": parse(read_tar_member(t, "manifest.json")),
        "repositories": parse(read_tar_member(t, "repositories")),
        "layout": parse(read_tar_member(t, "oci-layout")),
    }

def validate_dual_layout(d):
    """Semantic closure of this pinned Docker-save archive, not generic OCI admission."""
    c = d["config"]
    legacy = d["legacy"]
    require(set(legacy) == {"id", "created", "container_config", "config", "architecture", "os"},
            "legacy object shape")
    require(legacy["id"] == LEGACY_ID and LEGACY_ID not in (IMAGE[7:], LAYER[7:]),
            "legacy metadata identity (not a tag or layer)")
    require((legacy["architecture"], legacy["os"], legacy["created"]) ==
            (c["architecture"], c["os"], c["created"]), "legacy platform/time agreement")
    v = c["config"]
    require(set(v) == {"User", "Env", "Entrypoint", "WorkingDir", "Labels"},
            "pinned OCI execution config shape")
    inactive = {"Hostname": "", "Domainname": "", "User": "", "AttachStdin": False,
                "AttachStdout": False, "AttachStderr": False, "Tty": False,
                "OpenStdin": False, "StdinOnce": False, "Env": None, "Cmd": None,
                "Image": "", "Volumes": None, "WorkingDir": "", "Entrypoint": None,
                "OnBuild": None, "Labels": None}
    require(legacy["container_config"] == inactive, "legacy inactive container config")
    require(legacy["config"] == dict(inactive, **v), "legacy/OCI execution config agreement")
    om = d["manifest"]
    require(om["schemaVersion"] == 2 and
            om["mediaType"] == "application/vnd.oci.image.manifest.v1+json",
            "OCI manifest type")
    require(om["config"]["mediaType"] == "application/vnd.oci.image.config.v1+json" and
            om["layers"][0]["mediaType"] == "application/vnd.oci.image.layer.v1.tar",
            "OCI config/layer media types")
    idx = d["index"]
    require(idx["mediaType"] == "application/vnd.oci.image.index.v1+json" and
            idx["manifests"][0]["mediaType"] == om["mediaType"] and
            idx["manifests"][0]["annotations"] ==
            {"io.containerd.image.name": "docker.io/library/btse-r50:fixture",
             "org.opencontainers.image.ref.name": "fixture"}, "OCI index/tag identity")
    row = d["docker"][0]
    require(set(row) == {"Config", "RepoTags", "Layers", "LayerSources"} and
            row["LayerSources"] == {LAYER: om["layers"][0]}, "Docker/OCI layer source agreement")
    require(d["repositories"] == {"btse-r50": {"fixture": LAYER[7:]}},
            "Docker repository tag must bind exact layer (not legacy metadata)")
    require(d["layout"] == {"imageLayoutVersion": "1.0.0"}, "OCI layout marker")

def verify_inner(image_bytes, m):
    require(len(image_bytes) == 8030720, "archive length")
    require(sha(image_bytes) == TAR_SHA, "archive hash")
    require(m["archive"] == {"name": "fixture-image.tar", "bytes": len(image_bytes), "sha256": TAR_SHA}, "archive declaration")
    require(m["image_id"] == IMAGE and m["source_sha"] == SOURCE, "source or image mismatch")
    require(m["schema"] == "btse-generated-capsule-input/v1" and m["classification"] == "PREPARED_NOT_ADMITTED", "classification")
    require(m["architecture"] == "amd64" and m["network"] == "none", "architecture or network")
    require(m["generated_only"] is True and all(m[x] is False for x in ("production_ready", "registry_published", "native_truenas_executed")), "authority escalation")
    with tarfile.open(fileobj=io.BytesIO(image_bytes), mode="r:") as t:
        dirs = {"blobs", "blobs/sha256"}
        blobs = {path_of(x) for x in (IMAGE, LAYER, OCI_MANIFEST, LEGACY)}
        files = blobs | {"index.json", "manifest.json", "oci-layout", "repositories"}
        members = t.getmembers()
        require(len(members) == len(dirs | files) and {x.name for x in members} == dirs | files, "tar inventory")
        require(all(x.isdir() if x.name in dirs else x.isfile() for x in members), "tar member type")
        for path in blobs:
            require(sha(read_tar_member(t, path)) == path.rsplit("/", 1)[1], "blob digest")
        docker = parse(read_tar_member(t, "manifest.json"))
        require(len(docker) == 1, "image count")
        row = docker[0]
        require(row["Config"] == path_of(IMAGE) and row["Layers"] == [path_of(LAYER)] and row["RepoTags"] == ["btse-r50:fixture"], "Docker image mapping")
        index = parse(read_tar_member(t, "index.json"))
        require(index["schemaVersion"] == 2 and len(index["manifests"]) == 1, "OCI index")
        descriptor = index["manifests"][0]
        om = read_tar_member(t, path_of(OCI_MANIFEST))
        require(descriptor["digest"] == OCI_MANIFEST and descriptor["size"] == len(om), "OCI manifest identity")
        manifest = parse(om)
        config = read_tar_member(t, path_of(IMAGE))
        layer = read_tar_member(t, path_of(LAYER))
        require(manifest["config"]["digest"] == IMAGE and manifest["config"]["size"] == len(config), "OCI config binding")
        require(len(manifest["layers"]) == 1 and manifest["layers"][0]["digest"] == LAYER and manifest["layers"][0]["size"] == len(layer), "OCI layer binding")
        c = parse(config)
        require(c["rootfs"]["diff_ids"] == [LAYER] and c["architecture"] == "amd64" and c["os"] == "linux", "config platform")
        v = c["config"]
        require(v["User"] == "10001:10001" and v["Entrypoint"] == ["/usr/local/bin/btse-r42-server"], "config execution identity")
        require(v["Labels"]["org.opencontainers.image.revision"] == SOURCE and v["Labels"]["org.opencontainers.image.version"] == "0.0.0-generated-only", "source label")
        require(v["Labels"]["org.opencontainers.image.description"] == "INSECURE PUBLIC FIXTURE TOKEN - NEVER PUBLISH OR DEPLOY", "fixture warning")
        require(not v.get("ExposedPorts") and not v.get("Volumes"), "unexpected ports or volumes")
        validate_dual_layout(dual_layout_documents(t))
        with tarfile.open(fileobj=io.BytesIO(layer), mode="r:") as l:
            entries = l.getmembers()
            binary = "usr/local/bin/btse-r42-server"
            require(len(entries) == 4 and {x.name for x in entries} == {"usr", "usr/local", "usr/local/bin", binary}, "layer inventory")
            require(all(x.isdir() for x in entries if x.name != binary), "layer directory type")
            info = l.getmember(binary)
            require(info.isfile() and info.mode == 0o555, "fixture executable mode")
            executable = read_tar_member(l, binary)
            require(executable[:4] == b"\x7fELF", "not ELF")
    return {"schema": "btse-r53-custody/v1", "classification": "VERIFIED_BYTES_NOT_ADMITTED",
            "archive_format": "PINNED_DOCKER_SAVE_DUAL_LAYOUT", "oci_reachable_only": False,
            "legacy_metadata_digest": LEGACY, "legacy_metadata_id": LEGACY_ID,
            "source_sha": SOURCE, "zip_sha256": ZIP_SHA, "image_archive_sha256": TAR_SHA,
            "image_id": IMAGE, "layer_digest": LAYER, "oci_manifest_digest": OCI_MANIFEST,
            "executable_sha256": sha(executable), "native_truenas_executed": False, "production_ready": False}

def verify(raw, expected=ZIP_SHA):
    require(len(raw) <= MAX and sha(raw) == expected, "ZIP identity")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        members = z.infolist()
        require(len(members) == 2 and {i.filename for i in members} == {"fixture-image.tar", "manifest.json"}, "ZIP inventory")
        require(all(not i.is_dir() and 0 <= i.file_size <= MAX for i in members), "ZIP member bounds")
        require(z.testzip() is None, "ZIP CRC")
        m = parse(z.read("manifest.json"))
        image = z.read("fixture-image.tar")
    return verify_inner(image, m), image, m

def negative_checks(raw, image, manifest):
    def rejected(label, f):
        try:
            f()
        except (ValueError, KeyError, TypeError, zipfile.BadZipFile, tarfile.TarError):
            return label
        raise RuntimeError("negative accepted: " + label)
    def packed(m, extra=None):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("manifest.json", json.dumps(m))
            z.writestr("fixture-image.tar", image)
            if extra:
                z.writestr(extra, b"unexpected")
        return out.getvalue()
    cases = [rejected("changed_outer_bytes", lambda: verify(raw + b"x"))]
    for key, value in [("source_sha", "0"*40), ("image_id", "sha256:"+"0"*64),
                       ("production_ready", True), ("generated_only", False),
                       ("native_truenas_executed", True), ("network", "bridge"),
                       ("registry_published", True), ("classification", "ADMITTED"),
                       ("architecture", "arm64")]:
        changed = dict(manifest, **{key: value})
        candidate = packed(changed)
        cases.append(rejected(key, lambda: verify(candidate, sha(candidate))))
    candidate = packed(manifest, "extra.txt")
    cases.append(rejected("extra_zip_member", lambda: verify(candidate, sha(candidate))))
    cases.append(rejected("changed_image_archive", lambda: verify_inner(image[:-1] + bytes([image[-1]^1]), manifest)))
    # Exercise semantic checks directly so a changed digest cannot mask a
    # missing semantic rejection. Never accept these as alternate artifacts.
    with tarfile.open(fileobj=io.BytesIO(image), mode="r:") as t:
        docs = dual_layout_documents(t)
    validate_dual_layout(docs)
    def altered(label, path, value):
        candidate = json.loads(json.dumps(docs))
        parent = candidate
        for key in path[:-1]:
            parent = parent[key]
        parent[path[-1]] = value
        return rejected(label, lambda: validate_dual_layout(candidate))
    for label, path, value in [
        ("legacy_wrong_id", ("legacy", "id"), LAYER[7:]),
        ("legacy_wrong_platform", ("legacy", "architecture"), "arm64"),
        ("legacy_wrong_created", ("legacy", "created"), "different"),
        ("legacy_wrong_user", ("legacy", "config", "User"), "0:0"),
        ("legacy_wrong_entrypoint", ("legacy", "config", "Entrypoint"), ["/other"]),
        ("legacy_wrong_env", ("legacy", "config", "Env"), []),
        ("legacy_active_container_config", ("legacy", "container_config", "Cmd"), ["/other"]),
        ("legacy_extra_field", ("legacy", "unexpected"), True),
        ("legacy_wrong_tag_target", ("repositories", "btse-r50", "fixture"), LEGACY_ID),
        ("docker_wrong_layer_size", ("docker", 0, "LayerSources", LAYER, "size"), 1),
        ("oci_wrong_layer_type", ("manifest", "layers", 0, "mediaType"), "unknown"),
        ("oci_wrong_tag", ("index", "manifests", 0, "annotations", "org.opencontainers.image.ref.name"), "other"),
        ("oci_wrong_layout", ("layout", "imageLayoutVersion"), "2.0.0"),
    ]:
        cases.append(altered(label, path, value))
    return cases

def main():
    p = argparse.ArgumentParser()
    p.add_argument("archive", type=pathlib.Path)
    p.add_argument("--receipt", type=pathlib.Path, required=True)
    p.add_argument("--verified-image", type=pathlib.Path)
    p.add_argument("--negative", action="store_true")
    a = p.parse_args()
    require(a.archive.stat().st_size <= MAX, "archive size")
    raw = a.archive.read_bytes()
    receipt, image, manifest = verify(raw)
    if a.negative:
        receipt["negative_cases"] = negative_checks(raw, image, manifest)
    a.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    if a.verified_image:
        with a.verified_image.open("xb") as f:
            f.write(image)
    print(json.dumps(receipt, sort_keys=True))

if __name__ == "__main__":
    main()
