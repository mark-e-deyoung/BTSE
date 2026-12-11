"""Bind replay to the exact original and previously emitted R56 derivative.

Only public generated-fixture artifacts; no new candidate, network client,
native transport, registry publication, provider registration or admission.
"""
import argparse
import json
from pathlib import Path
import zipfile
import io
import project_transport as p
import verify_capsule as v

PROJECTION_ZIP = "b1dc2384aceef3fa67f0f405049424b9c55948c1ee95c850d6cf4c66d5840e78"
PROJECTION_HEAD = "4b9e921fa6a24e5f6033842c7cc4fa02eaacaf17"
PROJECTION_ARTIFACT = 16513025776
MODES = ("original", "closed-docker")

def read_parent(original_path, projection_path):
    v.require(original_path.stat().st_size <= v.MAX, "original bound")
    v.require(projection_path.stat().st_size <= v.MAX, "projection bound")
    original_zip = original_path.read_bytes()
    projection_zip = projection_path.read_bytes()
    custody, original, _ = v.verify(original_zip)
    views, proof, _ = p.project(original_zip)
    v.require(v.sha(projection_zip) == PROJECTION_ZIP, "R56 artifact identity")
    with zipfile.ZipFile(io.BytesIO(projection_zip)) as z:
        names = {"source.txt", "tests.txt", "transport/closed_docker.tar",
                 "transport/strict_oci.tar", "transport/projection.json"}
        entries = z.infolist()
        v.require(len(entries) == len(names) and {e.filename for e in entries} == names,
                  "R56 ZIP inventory")
        v.require(all(not e.is_dir() and 0 <= e.file_size <= v.MAX for e in entries), "R56 member bound")
        v.require(z.testzip() is None, "R56 CRC")
        v.require(z.read("source.txt").decode().strip() == PROJECTION_HEAD, "R56 source")
        v.require(v.parse(z.read("transport/projection.json")) == proof, "R56 projection receipt")
        for kind, data in views.items():
            v.require(z.read("transport/" + kind + ".tar") == data, "R56 retained derivative bytes")
        closed = z.read("transport/closed_docker.tar")
    return original, closed, custody

def prepare(original_path, projection_path, mode, archive_path, receipt_path):
    v.require(mode in MODES, "unexpected replay format")
    original, closed, custody = read_parent(original_path, projection_path)
    archive = original if mode == "original" else closed
    expected = v.TAR_SHA if mode == "original" else p.EXPECTED["closed_docker"]
    v.require(v.sha(archive) == expected, "selected archive identity")
    with archive_path.open("xb") as f:
        f.write(archive)
    binding = {"schema": "btse-r57-replay-input/v1", "classification": "PREPARED_NOT_ADMITTED",
               "format": mode, "parent_source": v.SOURCE, "parent_zip_sha256": v.ZIP_SHA,
               "projection_artifact": PROJECTION_ARTIFACT, "projection_zip_sha256": PROJECTION_ZIP,
               "projection_source": PROJECTION_HEAD, "selected_archive_sha256": expected,
               "image_id": v.IMAGE, "layer_digest": v.LAYER, "executable_sha256": custody["executable_sha256"],
               "native_executed": False, "provider_admitted": False, "production_ready": False}
    receipt_path.write_text(json.dumps(binding, sort_keys=True, indent=2) + "\n")
    print(json.dumps(binding, sort_keys=True))

if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("original", type=Path)
    a.add_argument("projection", type=Path)
    a.add_argument("--format", choices=MODES, required=True)
    a.add_argument("--archive", type=Path, required=True)
    a.add_argument("--receipt", type=Path, required=True)
    x = a.parse_args()
    prepare(x.original, x.projection, x.format, x.archive, x.receipt)
