"""Read-only, generated-data BTSE consumer qualification contract.

Adapt the existing Foundry target/lifecycle planners, not their execution plane.
No RPC, registry contact, guest creation, socket deletion or apply authorization.
Only synthetic transport/observation inputs; a matching result is NOT native evidence.
"""
import hashlib
import json
import re

SOURCE = "13f4591386148c39e1df92b728f45ff696c4371e"
ARCHIVE = "42683fcd8b6c507b412a6b3ead430474958446c6e53fe6dbf7f1d3b1c9ebed9c"
ZIP_SHA = "b208b68570bf858bda1214c8223be4595da7c208b8fba663e20ee07c8f3d5664"
IMAGE = "sha256:498074d85c9f050b0551fcc221ccd75f9e5c15855510640ffd2e1bc65ba0973c"
TARGET = "25.10.7"
PROFILE = "1320cc849a9cc1e7ff6bd78989fc0e4708397248"
MIDDLEWARE = "8ede398839710e56893d88ce85088139d8fab18e"
APP = "rdte-btse"
DATASET = "rdtepool/rdte-btse-state"
OWNER = hashlib.sha256((SOURCE + ":" + TARGET + ":" + DATASET + ":synthetic").encode()).hexdigest()
HEX = re.compile(r"[0-9a-f]{64}")
REF = re.compile(r"127[.]0[.]0[.]1:15431/btse-guest-fixture@sha256:[0-9a-f]{64}")
TRANSPORT = {
    "classification": "SYNTHETIC_MODEL_NOT_NATIVE",
    "source_sha": SOURCE, "zip_sha256": ZIP_SHA, "archive_sha256": ARCHIVE,
    "image_config_id": IMAGE, "manifest_config_id": IMAGE, "target_version": TARGET,
    "generated_only": True, "external_publication": False, "native_executed": False,
    "native_apply_authorized": False,
}

class Refusal(ValueError):
    pass

def require(test, code):
    if not test:
        raise Refusal(code)

def exact(value, expected):
    return type(value) is type(expected) and value == expected

def digest(value):
    return type(value) is str and HEX.fullmatch(value) is not None

def typed_json_equal(left, right):
    """JSON equality that never conflates booleans and integers."""
    if type(left) is not type(right):
        return False
    if type(right) is dict:
        return (all(type(k) is str for k in left) and left.keys() == right.keys()
                and all(typed_json_equal(left[k], v) for k, v in right.items()))
    if type(right) is list:
        return len(left) == len(right) and all(typed_json_equal(x, y) for x, y in zip(left, right))
    return left == right

def prepare(transport):
    require(type(transport) is dict and set(transport) == set(TRANSPORT) | {"guest_ref", "manifest_digest"}, "TRANSPORT_SHAPE")
    require(all(exact(transport[k], v) for k, v in TRANSPORT.items()), "TRANSPORT_BINDING")
    ref = transport["guest_ref"]
    require(type(ref) is str and REF.fullmatch(ref) is not None, "IMMUTABLE_LOCAL_REFERENCE")
    require(transport["manifest_digest"] == ref.split("@")[1], "MANIFEST_BINDING")
    # This is a proposed synthetic control shape only; guest-local image transport
    # and native lowering/readback are deliberately not implemented or asserted.
    compose = {"services": {APP: {
        "image": ref, "user": "10001:10001", "network_mode": "none",
        "read_only": True, "restart": "no", "pull_policy": "never",
        "environment": {"BTSE_R42_GENERATED_ONLY": "1"},
        "volumes": [{"type": "bind", "source": "/mnt/" + DATASET,
                     "target": "/state", "read_only": False}],
        "labels": {"org.sempersupra.rdte.owner": OWNER},
        "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        "pids_limit": 64, "mem_limit": 134217728,
    }}}
    return {"classification": "PREPARED_NOT_ADMITTED", "native_executed": False,
            "native_apply_authorized": False, "production_authorized": False,
            "provider_registered": False, "compose": compose,
            "dataset": DATASET, "dataset_uid": 10001, "dataset_gid": 10001,
            "dataset_mode": "0700", "target_version": TARGET}

def plan_only(lifecycle, registry, transport, observation, operation, token=None):
    """Call the actual pinned Foundry planners without overriding their policy."""
    prepared = prepare(transport)
    rows = [r for r in registry["targets"] if r.get("version") == TARGET]
    require(len(rows) == 1, "TARGET_CARDINALITY")
    row = rows[0]
    require(row["profile_contract"]["profile_blob_sha"] == PROFILE and
            row["profile_contract"]["middleware_commit"] == MIDDLEWARE, "PROFILE_DRIFT")
    require(row["apply_qualified"] is False, "TARGET_POLICY_CHANGED_REVIEW_REQUIRED")
    require(observation.get("system", {}).get("version") in (TARGET, "TrueNAS-" + TARGET), "TARGET_MISMATCH")
    require(observation.get("operation", {}).get("state") == "stable", "AMBIGUOUS_OPERATION")
    app = observation.get("app", {})
    require(app.get("present") is False or app.get("name") == APP, "FOREIGN_APP")
    desired = {"app_name": APP, "materialization_identity": "sha256:" +
               lifecycle.target.canonical_sha256(prepared["compose"])}
    if operation == "MATERIALIZE":
        require(token is None, "UNEXPECTED_TOKEN")
        decision = lifecycle.target.plan(observation, desired, registry)
    else:
        intent = {"schema": lifecycle.SCHEMA, "operation": operation,
                  "adapter": "foundry-custom", **desired}
        if operation in ("ENSURE_ABSENT", "REINSTALL"):
            intent["delete_policy"] = "retain-data"
        if token is not None:
            intent["operation_token"] = token
        decision = lifecycle.plan(observation, intent, registry)
    require(decision["status"] == "BLOCKED" and decision["action"] == "BLOCKED",
            "UNEXPECTED_PLANNER_ADMISSION")
    require("target profile is not apply-qualified" in decision["blockers"], "MISSING_POLICY_REFUSAL")
    return {"classification": "PREPARED_NOT_ADMITTED", "native_apply_authorized": False,
            "native_executed": False, "production_authorized": False, "generic_decision": decision}

def check_normalized_observation(transport, observation):
    """Compare synthetic independent-observer-shaped fields; never confer authority.

    Real observation acquisition, trusted provenance, full inventory and retirement
    remain coordinator/Foundry requirements outside this pure comparison.
    """
    prepared = prepare(transport)
    require(type(observation) is dict, "OBSERVATION_SHAPE")
    require(observation.get("classification") == "SYNTHETIC_MODEL_NOT_NATIVE", "OBSERVATION_SCOPE")
    require(observation.get("source_sha") == SOURCE and observation.get("target_version") == TARGET
            and observation.get("image_config_id") == IMAGE, "OBSERVED_IDENTITY")
    require(typed_json_equal(observation.get("compose"), prepared["compose"]), "CONFIG_DRIFT")
    require(observation.get("dataset") == DATASET and observation.get("owner") == OWNER
            and exact(observation.get("dataset_uid"), 10001)
            and exact(observation.get("dataset_gid"), 10001)
            and observation.get("dataset_mode") == "0700", "DATASET_OWNERSHIP")
    require(observation.get("health_production_ready") is False
            and observation.get("health_acquisition_api") is False, "CAPABILITY_ESCALATION")
    require(observation.get("states") == ["QUEUED", "QUEUED", "QUEUED", "QUEUED", "CANCELLED", "CANCELLED"], "TASK_STATE_DRIFT")
    require(exact(observation.get("invalid_credential_status"), 401), "REFUSAL_DRIFT")
    phases = observation.get("recovery_phases")
    require(type(phases) is list and len(phases) == 2, "RECOVERY_CARDINALITY")
    for p, expected in zip(phases, ("queued", "cancelled")):
        require(type(p) is dict, "RECOVERY_PHASE_SHAPE")
        require(p.get("phase") == expected and exact(p.get("abrupt_exit"), 137)
                and exact(p.get("stale_refusal_exit"), 79), "RECOVERY_REFUSAL")
        require(p.get("stopped_owned_workload") is True
                and p.get("socket_identity_unchanged") is True, "RECOVERY_OWNERSHIP")
        hashes = p.get("journal_hashes")
        require(type(hashes) is list and len(hashes) == 3 and all(digest(x) for x in hashes)
                and hashes[0] == hashes[1] == hashes[2], "JOURNAL_DRIFT")
    # Model zero residue, NOT a native inventory proof. Missing counts refuse.
    final = observation.get("final_inventory", {})
    require(type(final) is dict and set(final) == {"app", "dataset", "socket", "workload", "network"} and
            all(exact(v, 0) for v in final.values()), "RESIDUE_OR_MISSING_OBSERVATION")
    return {"classification": "SYNTHETIC_OBSERVATION_CONTRACT_MATCH",
            "native_executed": False, "native_apply_authorized": False,
            "production_authorized": False}
