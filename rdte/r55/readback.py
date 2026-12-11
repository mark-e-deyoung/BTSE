"""Pure source-backed projection of synthetic TrueNAS 25.10.7 API readbacks.

No RPC, guest, mutation, credential, provider registration or admission.
A match is a synthetic API-shape result, not a native effect or cleanup witness.
Pinned middleware source: consumer_contract.MIDDLEWARE.
"""
import hashlib
import json
import math
import re
import stat

import consumer_contract as b

MOUNT = "/mnt/" + b.DATASET
OWNER_PROPERTY = "org.sempersupra:rdte-owner"
HEX = re.compile(r"[0-9a-f]{64}")
WORKLOAD_FIELDS = {"containers", "used_ports", "used_host_ips", "container_details",
                   "volumes", "images", "networks"}
SCOPE = "SYNTHETIC_API_SHAPE_NOT_NATIVE"

def mapping(value, code):
    b.require(type(value) is dict, code)
    return value

def equal_json(left, right):
    """JSON structural equality with strict scalar types (True is not 1)."""
    if type(left) is not type(right):
        return False
    if type(right) is dict:
        return (all(type(k) is str for k in left) and left.keys() == right.keys()
                and all(equal_json(left[k], v) for k, v in right.items()))
    if type(right) is list:
        return len(left) == len(right) and all(equal_json(a, c) for a, c in zip(left, right))
    return left == right

def text(value):
    return type(value) is str and 0 < len(value) <= 128 and value.strip() == value

def count(value, minimum=0):
    return type(value) is int and value >= minimum

def sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()

def context(expected, envelope):
    """Bind modeled readbacks to a separate expected fixture context.

    This compares identifiers; it cannot authenticate their origin.
    """
    mapping(expected, "EXPECTED_CONTEXT")
    mapping(envelope, "ENVELOPE")
    b.require(set(expected) == {"session", "boot", "pool", "observation_id", "sequence"},
              "CONTEXT_FIELDS")
    b.require(all(text(expected[k]) for k in ("session", "boot", "pool", "observation_id"))
              and count(expected["sequence"], 1), "CONTEXT_IDENTITY")
    b.require(equal_json(envelope.get("context"), expected), "CONTEXT_MISMATCH")
    b.require(envelope.get("classification") == SCOPE
              and envelope.get("source_sha") == b.SOURCE
              and envelope.get("middleware_commit") == b.MIDDLEWARE
              and envelope.get("target_version") in (b.TARGET, "TrueNAS-" + b.TARGET),
              "SCOPE_OR_SOURCE_DRIFT")
    return dict(expected)

def result(kind, binding, **fields):
    return {"classification": kind, "context": binding,
            "native_executed": False, "native_apply_authorized": False,
            "runtime_identity_proven": False, "quiescence_proven": False,
            "cleanup_proven": False, "collector_independence_proven": False,
            **fields}

def app_readback(transport, expected, envelope):
    """Map app.query and app.config without confusing config with runtime.

    STOPPED uses default empty workload values in the pinned query implementation.
    Neither STOPPED nor an empty query proves absence of other host resources.
    """
    ctx = context(expected, envelope)
    desired = b.prepare(transport)["compose"]
    rows = envelope.get("app_rows")
    b.require(type(rows) is list and len(rows) <= 1, "APP_CARDINALITY")
    if not rows:
        b.require(envelope.get("app_config") is None, "ABSENT_CONFIG_CONFLICT")
        return result("APP_QUERY_EMPTY_NOT_ABSENCE_PROOF", ctx, app_present=False)
    row = mapping(rows[0], "APP_ROW")
    b.require(row.get("id") == b.APP and row.get("name") == b.APP
              and row.get("custom_app") is True, "APP_IDENTITY")
    b.require(equal_json(envelope.get("app_config"), desired), "STORED_CONFIG_DRIFT")
    # Optional app.query config must agree with the separate app.config response.
    if row.get("config") is not None:
        b.require(equal_json(row["config"], desired), "QUERY_CONFIG_CONFLICT")
    w = mapping(row.get("active_workloads"), "WORKLOAD_SHAPE")
    b.require(set(w) == WORKLOAD_FIELDS, "WORKLOAD_FIELDS")
    b.require(all(equal_json(w[k], []) for k in ("used_ports", "used_host_ips", "networks")),
              "APP_EXPOSURE")
    state = row.get("state")
    b.require(state in ("RUNNING", "STOPPED"), "APP_UNSTABLE")
    if state == "STOPPED":
        b.require(b.exact(w["containers"], 0) and
                  all(equal_json(w[k], []) for k in ("container_details", "volumes", "images")),
                  "STOPPED_QUERY_CONFLICT")
        return result("APP_QUERY_STOPPED_NOT_QUIESCENCE_PROOF", ctx,
                      app_present=True, stored_config_sha256=sha(desired))
    b.require(b.exact(w["containers"], 1) and type(w["container_details"]) is list
              and len(w["container_details"]) == 1, "WORKLOAD_CARDINALITY")
    c = mapping(w["container_details"][0], "CONTAINER_ROW")
    b.require(type(c.get("id")) is str and HEX.fullmatch(c["id"]) is not None
              and c.get("service_name") == b.APP and c.get("state") == "running",
              "CONTAINER_IDENTITY")
    ref = transport["guest_ref"]
    b.require(c.get("image") == ref and equal_json(w["images"], [ref]), "IMAGE_REFERENCE_DRIFT")
    b.require(equal_json(c.get("port_config"), []), "CONTAINER_PORTS")
    mounts = c.get("volume_mounts")
    b.require(type(mounts) is list and len(mounts) == 1, "MOUNT_CARDINALITY")
    m = mapping(mounts[0], "MOUNT_ROW")
    b.require(set(m) == {"source", "destination", "mode", "type"}
              and m["source"] == MOUNT and m["destination"] == "/state"
              and m["type"] == "bind" and m["mode"] in ("", "rw"), "MOUNT_DRIFT")
    # Raw Docker Mounts.Mode can be empty; this is not effective RW evidence.
    b.require(equal_json(w["volumes"], mounts), "AGGREGATE_MOUNT_CONFLICT")
    return result("APP_QUERY_RUNNING_CONFIG_MATCH_NOT_RUNTIME_PROOF", ctx,
                  app_present=True, stored_config_sha256=sha(desired),
                  observed_container_id=c["id"], observed_image_reference=ref)

def metadata(row, path, kind, is_mountpoint):
    row = mapping(row, "STAT_ROW")
    b.require(row.get("realpath") == path and row.get("type") == kind
              and row.get("is_mountpoint") is is_mountpoint and row.get("is_ctldir") is False,
              "STAT_PATH_OR_TYPE")
    mode = row.get("mode")
    b.require(count(mode) and (stat.S_ISDIR(mode) if kind == "DIRECTORY" else stat.S_ISREG(mode)),
              "STAT_MODE_TYPE")
    b.require(b.exact(row.get("uid"), 10001) and b.exact(row.get("gid"), 10001)
              and row.get("acl") is False, "STAT_OWNER_OR_ACL")
    for key, minimum in (("dev", 0), ("mount_id", 1), ("inode", 1)):
        b.require(count(row.get(key), minimum), "STAT_IDENTITY")
    born = row.get("btime")
    b.require(type(born) in (int, float) and math.isfinite(born) and born > 0, "STAT_BIRTH_TIME")
    return {k: row[k] for k in ("dev", "mount_id", "inode", "btime")}

def storage_readback(expected, envelope):
    """Map pool.dataset.query, filesystem.stat/statfs to same-mount identity.

    A mounted-session identity is not a ZFS GUID or cross-boot storage identity.
    """
    ctx = context(expected, envelope)
    rows = envelope.get("dataset_rows")
    b.require(type(rows) is list and len(rows) == 1, "DATASET_CARDINALITY")
    ds = mapping(rows[0], "DATASET_ROW")
    b.require(ds.get("id") == b.DATASET and ds.get("name") == b.DATASET
              and ds.get("type") == "FILESYSTEM" and ds.get("mountpoint") == MOUNT,
              "DATASET_IDENTITY")
    props = mapping(ds.get("user_properties"), "DATASET_PROPERTIES")
    owner = mapping(props.get(OWNER_PROPERTY), "OWNER_PROPERTY")
    b.require(owner.get("source") == "LOCAL" and owner.get("value") == b.OWNER, "OWNER_DRIFT")
    root = metadata(envelope.get("root_stat"), MOUNT, "DIRECTORY", True)
    b.require(stat.S_IMODE(envelope["root_stat"]["mode"]) == 0o700, "ROOT_MODE")
    fs = mapping(envelope.get("root_statfs"), "STATFS_ROW")
    b.require(fs.get("fstype") == "zfs" and fs.get("source") == b.DATASET
              and fs.get("dest") == MOUNT and text(fs.get("fsid")), "MOUNT_SOURCE")
    mount_id = sha({"scope": "same_mount_only", "session": ctx["session"], "boot": ctx["boot"],
                    "pool": ctx["pool"], "dataset": b.DATASET, "fsid": fs["fsid"], "root": root})
    return result("MOUNTED_DATASET_METADATA_MATCH_NOT_CLEANUP_PROOF", ctx,
                  dataset_identity=mount_id, identity_scope="same_mount_only")

def compare_retained(before, after):
    """Compare two already mapped synthetic observations, not live provenance."""
    for r in (before, after):
        mapping(r, "RETENTION_ROW")
        b.require(r.get("classification") == "MOUNTED_DATASET_METADATA_MATCH_NOT_CLEANUP_PROOF"
                  and r.get("identity_scope") == "same_mount_only"
                  and r.get("native_executed") is False
                  and b.digest(r.get("dataset_identity")), "RETENTION_SCOPE")
    first = mapping(before.get("context"), "BEFORE_CONTEXT")
    last = mapping(after.get("context"), "AFTER_CONTEXT")
    b.require(all(text(first.get(k)) and first.get(k) == last.get(k)
                  for k in ("session", "boot", "pool")), "SESSION_DRIFT")
    b.require(text(first.get("observation_id")) and text(last.get("observation_id"))
              and first["observation_id"] != last["observation_id"]
              and count(first.get("sequence"), 1) and count(last.get("sequence"), 1)
              and first["sequence"] < last["sequence"], "OBSERVATION_ORDER")
    b.require(before["dataset_identity"] == after["dataset_identity"], "MOUNT_REPLACED")
    return result("SYNTHETIC_MOUNT_RETENTION_MATCH", dict(last),
                  identity_scope="same_mount_only", retained_bytes_proven=False)
