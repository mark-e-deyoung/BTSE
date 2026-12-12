#!/usr/bin/env python3
"""R69: read-only GitHub source-graph reconciliation, never merge/close/delete.

Input is public repository metadata. The test/CI collector uses a read-only
GITHUB_TOKEN exclusively against the exact allowlisted api.github.com repo.
Results are *triage*, not GitHub or DLE authority to accept/release any PR.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.error
import urllib.request

REPO = "mark-e-deyoung/BTSE"
API = "https://api.github.com"
SHA = re.compile(r"^[0-9a-f]{40}$")
REF = re.compile(r"^[A-Za-z0-9._/-]{1,160}$")
MAX_RESPONSE = 4 * 1024 * 1024
MAX_SNAPSHOT = 1024 * 1024
MAX_PAGES = 6


class Refusal(ValueError):
    pass


def require(condition: bool, code: str):
    if not condition:
        raise Refusal(code)


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "DUPLICATE_JSON_FIELD")
        result[key] = value
    return result


def decode(raw: bytes, max_bytes: int = MAX_SNAPSHOT):
    def bad_constant(_):
        raise Refusal("NONFINITE_JSON")
    require(0 < len(raw) <= max_bytes <= MAX_RESPONSE, "JSON_SIZE_REFUSED")
    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=bad_constant)
    except (ValueError, UnicodeError, RecursionError) as error:
        if isinstance(error, Refusal):
            raise
        raise Refusal("MALFORMED_JSON") from error


def read_checked(path: Path):
    path = Path(path)
    require(path.is_absolute() and not path.is_symlink() and path.is_file(),
            "INPUT_PATH_REFUSED")
    return decode(path.read_bytes())


def save_new(path: Path, value):
    path = Path(path)
    require(path.is_absolute() and not path.exists() and not path.is_symlink()
            and path.parent.is_dir(), "OUTPUT_PATH_REFUSED")
    raw = json.dumps(value, indent=2, sort_keys=True, allow_nan=False).encode() + b"\n"
    require(0 < len(raw) <= MAX_SNAPSHOT, "OUTPUT_SIZE_REFUSED")
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())


def fetch(path: str, token: str):
    require(path.startswith("/repos/mark-e-deyoung/BTSE/") or
            path == "/repos/mark-e-deyoung/BTSE", "NON_REPOSITORY_ENDPOINT_REFUSED")
    require(len(path) <= 180 and "\n" not in path, "NON_REPOSITORY_ENDPOINT_REFUSED")
    headers = {"Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28",
               "Authorization": "Bearer " + token,
               "User-Agent": "BTSE-R69-read-only-census"}
    request = urllib.request.Request(API + path, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=16) as response:
            require(response.status == 200, "GITHUB_FETCH_REFUSED")
            raw = response.read(MAX_RESPONSE + 1)
    except (OSError, urllib.error.HTTPError) as error:
        raise Refusal("GITHUB_FETCH_UNAVAILABLE") from error
    require(len(raw) <= MAX_RESPONSE, "GITHUB_RESPONSE_BUDGET")
    return decode(raw, MAX_RESPONSE)


def pages(kind: str, token: str):
    require(kind in ("pulls", "branches", "issues"), "GITHUB_ENDPOINT_REFUSED")
    collected = []
    count = 0
    for page in range(1, MAX_PAGES + 1):
        path = (f"/repos/{REPO}/{kind}?per_page=100&page={page}" +
                ("&state=open" if kind != "branches" else ""))
        items = fetch(path, token)
        require(type(items) is list, "GITHUB_PAGE_REFUSED")
        count += 1
        collected.extend(items)
        require(len(collected) <= 500, "GITHUB_CENSUS_BUDGET_REFUSED")
        if len(items) < 100:
            return collected, count
    raise Refusal("GITHUB_CENSUS_INCOMPLETE")


def capture_live():
    require(os.getenv("GITHUB_REPOSITORY") == REPO,
            "WRONG_GITHUB_REPOSITORY")
    token = os.getenv("GITHUB_TOKEN", "")
    require(12 <= len(token) <= 4096 and "\n" not in token,
            "READONLY_TOKEN_UNAVAILABLE")
    repository = fetch(f"/repos/{REPO}", token)
    pulls, npr = pages("pulls", token)
    branches, nbr = pages("branches", token)
    issues, nis = pages("issues", token)
    # No bodies, private refs, tokens, external URLs or other account data
    # are retained in a public CI artifact.
    safe_pull = []
    for p in pulls:
        safe_pull.append({
            "number": p["number"], "title": p["title"],
            "state": p["state"], "draft": p["draft"],
            "head_ref": p["head"]["ref"], "head_sha": p["head"]["sha"],
            "head_repo": (p["head"].get("repo") or {}).get("full_name"),
            "base_ref": p["base"]["ref"], "base_sha": p["base"]["sha"],
            "base_repo": (p["base"].get("repo") or {}).get("full_name"),
        })
    return {
        "schema": "btse-r69-public-github-census/v1",
        "repository": REPO,
        "public_repo": repository.get("private") is False,
        "default_branch": repository.get("default_branch"),
        "archived": repository.get("archived"),
        "pull_requests": sorted(safe_pull, key=lambda x: x["number"]),
        "branches": sorted([
            {"name": b["name"], "sha": b["commit"]["sha"]} for b in branches
        ], key=lambda b: b["name"]),
        "non_pr_open_issues": sorted([
            {"number": i["number"], "title": i["title"]}
            for i in issues if "pull_request" not in i
        ], key=lambda x: x["number"]),
        "api_pages": {"pulls": npr, "branches": nbr, "issues": nis},
        "collection": "DIRECT_GITHUB_PUBLIC_READ_ONLY",
    }


def critical(authority):
    require(type(authority) is dict and
            authority.get("schema") == "btse-r69-reconciliation-anchor/v1" and
            authority.get("repository") == REPO, "AUTHORITY_SHAPE_REFUSED")
    require(authority.get("classification") ==
            "PUBLIC_SOURCE_GRAPH_ONLY_NOT_RELEASE_AUTHORITY",
            "AUTHORITY_PROMOTION_REFUSED")
    for field in ("allow_merge_to_main", "allow_close_pr", "allow_delete_branch",
                  "external_credentials_used", "fully_operational", "production_ready"):
        require(authority.get(field) is False, "FORBIDDEN_" + field.upper())
    require(authority.get("native_request_987") == "HELD" and
            authority.get("semantic_cpe_486") == "RESEARCH_ONLY_NO_PROMOTION" and
            authority.get("worktrees_user_owned") == "UNKNOWN_NOT_INSPECTED",
            "RELEASE_GATE_DRIFT")
    for key in ("baseline_main", "last_qualified_hosted"):
        require(type(authority.get(key)) is str and SHA.fullmatch(authority[key]),
                "SOURCE_PIN_INVALID")
    wanted = authority.get("critical_prs")
    require(type(wanted) is list and 6 <= len(wanted) <= 30, "CRITICAL_SET_REFUSED")
    ids = set()
    for p in wanted:
        require(type(p) is dict and type(p.get("number")) is int and
                1 <= p["number"] <= 10000 and
                type(p.get("head")) is str and SHA.fullmatch(p["head"]) and
                p["number"] not in ids, "CRITICAL_PIN_REFUSED")
        ids.add(p["number"])
    require(71 in ids, "MISSING_LAST_VERIFIED_PR")
    return {p["number"]: p for p in wanted}


def clean_snapshot(value):
    require(type(value) is dict and
            value.get("schema") == "btse-r69-public-github-census/v1" and
            value.get("repository") == REPO and
            value.get("public_repo") is True and
            value.get("default_branch") == "main" and
            value.get("archived") is False, "GITHUB_REPOSITORY_DRIFT")
    require(value.get("collection") == "DIRECT_GITHUB_PUBLIC_READ_ONLY",
            "GITHUB_SOURCE_UNTRUSTED")
    pulls = value.get("pull_requests")
    branches = value.get("branches")
    issues = value.get("non_pr_open_issues")
    require(type(pulls) is list and type(branches) is list and
            type(issues) is list and len(pulls) <= 500 and len(branches) <= 500,
            "GITHUB_INVENTORY_SHAPE_REFUSED")
    pull_by_number, branch_by_name = {}, {}
    for p in pulls:
        require(type(p) is dict and set(p) == {
            "number", "title", "state", "draft", "head_ref", "head_sha",
            "head_repo", "base_ref", "base_sha", "base_repo"}, "PR_SHAPE_REFUSED")
        n = p["number"]
        require(type(n) is int and n >= 1 and n not in pull_by_number and
                type(p["title"]) is str and 1 <= len(p["title"]) <= 400 and
                p["state"] == "open" and type(p["draft"]) is bool and
                type(p["head_ref"]) is str and REF.fullmatch(p["head_ref"]) and
                type(p["base_ref"]) is str and REF.fullmatch(p["base_ref"]) and
                type(p["head_sha"]) is str and SHA.fullmatch(p["head_sha"]) and
                type(p["base_sha"]) is str and SHA.fullmatch(p["base_sha"]) and
                p["head_repo"] == REPO and p["base_repo"] == REPO,
                "PR_IDENTITY_OR_FORK_DRIFT")
        pull_by_number[n] = p
    for b in branches:
        require(type(b) is dict and set(b) == {"name", "sha"} and
                type(b["name"]) is str and REF.fullmatch(b["name"]) and
                type(b["sha"]) is str and SHA.fullmatch(b["sha"]) and
                b["name"] not in branch_by_name, "BRANCH_REF_DRIFT")
        branch_by_name[b["name"]] = b["sha"]
    for i in issues:
        require(type(i) is dict and set(i) == {"number","title"} and
                type(i["number"]) is int and type(i["title"]) is str,
                "PUBLIC_ISSUE_SHAPE_REFUSED")
    return pull_by_number, branch_by_name


def classify(p):
    n = p["number"]
    title = p["title"].lower()
    if "fcde" in title:
        return "FOREIGN_DOMAIN_DONOR_REQUIRES_OWNER_RECONCILIATION"
    if n >= 72:
        return "NEW_UNQUALIFIED_CANDIDATE_RETAIN"
    if n >= 68:
        return "HOSTED_FUNCTIONAL_STACK_RETAIN_DRAFT"
    if n >= 65:
        return "SEPARATE_OBSERVABILITY_LINEAGE_RETAIN"
    if n >= 54:
        return "NATIVE_CUSTODY_DONOR_RETAIN_HELD"
    return "RESEARCH_OR_TASK_DONOR_RETAIN"


def evaluate(snapshot, authority):
    pins = critical(authority)
    pull_by_number, branch_by_name = clean_snapshot(snapshot)
    require(len(pull_by_number) >= authority["minimum_prior_open_prs"],
            "OPEN_PR_COUNT_UNEXPECTED_DROP")
    require("main" in branch_by_name and
            branch_by_name["main"] == authority["baseline_main"],
            "RELEASE_MAIN_DRIFT_REQUIRES_RECONCILIATION")
    require(branch_by_name.get(authority["stable_checkpoint"]) ==
            authority["last_qualified_hosted"], "CHECKPOINT_HEAD_DRIFT")
    prior = authority["prior_checkpoint"]
    require(type(prior) is dict and
            branch_by_name.get(prior.get("name")) == prior.get("sha"),
            "PRIOR_CHECKPOINT_DRIFT")
    for n, pin in pins.items():
        p = pull_by_number.get(n)
        require(p is not None, "MISSING_CRITICAL_PR")
        require(p["head_sha"] == pin["head"] and
                branch_by_name.get(p["head_ref"]) == p["head_sha"] and
                p["draft"] is True, "CRITICAL_HEAD_OR_STATE_DRIFT")
        if "base_pr" in pin:
            ancestor = pull_by_number.get(pin["base_pr"])
            require(ancestor is not None and
                    p["base_ref"] == ancestor["head_ref"] and
                    p["base_sha"] == ancestor["head_sha"],
                    "CRITICAL_ANCESTRY_DRIFT")
        elif "base" in pin:
            require(p["base_ref"] == pin["base"] and
                    p["base_sha"] == branch_by_name[pin["base"]],
                    "CRITICAL_BASE_DRIFT")
    # Every active PR's base still exists; if it no longer does, preserve the
    # candidate and require human reconciliation rather than silently retarget.
    missing_bases = sorted({
        p["base_ref"] for p in pull_by_number.values()
        if p["base_ref"] not in branch_by_name
    })
    referenced = {p["head_ref"] for p in pull_by_number.values()}
    unpaired = sorted(b for b in branch_by_name
                      if b != "main" and b not in referenced)
    decisions = [{
        "number": n, "head_sha": p["head_sha"],
        "base_ref": p["base_ref"], "disposition": classify(p),
        "merge_to_main": False, "close_pr": False, "delete_branch": False,
    } for n,p in sorted(pull_by_number.items())]
    require(not missing_bases, "UNRESOLVED_BASE_BRANCH")
    return {
        "schema": "btse-r69-readonly-reconciliation/v1",
        "classification": "PUBLIC_SOURCE_GRAPH_RECONCILED_NOT_RELEASE",
        "repository": REPO,
        "last_qualified_hosted_sha": authority["last_qualified_hosted"],
        "stable_checkpoint": authority["stable_checkpoint"],
        "release_main_sha": authority["baseline_main"],
        "current_open_pr_count": len(pull_by_number),
        "current_branch_count": len(branch_by_name),
        "current_open_non_pr_issue_count": len(snapshot["non_pr_open_issues"]),
        "critical_exact_source_pins_passed": len(pins),
        "missing_base_branches": missing_bases,
        "unpaired_branch_refs_retain": unpaired,
        "pr_dispositions": decisions,
        "no_automatic_merge_close_delete": True,
        "native_admission": "HELD",
        "cpe_semantic_promotion": False,
        "local_user_worktrees": "UNKNOWN_NOT_INSPECTED",
        "main_release_authorized": False,
        "independently_qualified_native_effect": False,
        "production_ready": False,
        "input_sha256": hashlib.sha256(canonical(snapshot)).hexdigest(),
        "anchor_sha256": hashlib.sha256(canonical(authority)).hexdigest(),
    }


def checkout_provenance(root: Path, required: str):
    root = Path(root)
    require(root.is_absolute() and root.is_dir(), "CHECKOUT_ROOT_REFUSED")
    def git(*args):
        p = subprocess.run(["git", "-C", str(root), *args],
                           capture_output=True, text=True, timeout=12)
        require(p.returncode == 0, "CHECKOUT_PROVENANCE_REFUSED")
        return p.stdout
    head = git("rev-parse","HEAD").strip()
    require(SHA.fullmatch(head), "CHECKOUT_HEAD_REFUSED")
    git("merge-base","--is-ancestor",required,head)
    worktrees=git("worktree","list","--porcelain")
    ephemeral = sum(line.startswith("worktree ") for line in worktrees.splitlines())
    require(ephemeral >= 1, "HOSTED_WORKTREE_MISSING")
    return {
        "checkout_head_sha": head,
        "required_ancestor_sha": required,
        "checkout_is_descendant": True,
        "ephemeral_runner_worktree_count": ephemeral,
        "worktree_paths_retained": False,
        "user_machine_worktrees_inspected": False,
    }


def render_text(report):
    return "\n".join([
        "BTSE HOSTED PUBLIC SOURCE GRAPH — NOT RELEASE AUTHORITY",
        f"Open PRs: {report['current_open_pr_count']}",
        f"Remote branches: {report['current_branch_count']}",
        f"Critical source pins: {report['critical_exact_source_pins_passed']}",
        f"Preserved unpaired branches: {len(report['unpaired_branch_refs_retain'])}",
        f"Main: {report['release_main_sha']}",
        f"Hosted checkpoint: {report['last_qualified_hosted_sha']}",
        "Local user worktrees: UNKNOWN (not inspected)",
        "No merge, closure or branch deletion authorized",
        "Native admission: HELD; production: NOT QUALIFIED",
        "",
    ])


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--capture", action="store_true")
    p.add_argument("--snapshot",type=Path,required=True)
    p.add_argument("--authority",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--text-out",type=Path,required=True)
    p.add_argument("--checkout",type=Path)
    args=p.parse_args(argv)
    try:
        anchor=read_checked(args.authority)
        if args.capture:
            data=capture_live()
            save_new(args.snapshot,data)
        else:
            data=read_checked(args.snapshot)
        report=evaluate(data,anchor)
        if args.checkout is not None:
            report["hosted_checkout"] = checkout_provenance(args.checkout,
                                                           anchor["last_qualified_hosted"])
        save_new(args.out,report)
        require(args.text_out.is_absolute() and args.text_out.parent.is_dir()
                and not args.text_out.exists(), "TEXT_OUTPUT_REFUSED")
        args.text_out.write_text(render_text(report))
        print("PUBLIC_BTSE_SOURCE_RECONCILIATION_PASS")
        return 0
    except (Refusal,OSError,ValueError) as e:
        print("PUBLIC_BTSE_SOURCE_RECONCILIATION_HELD:" +
              (str(e) if isinstance(e,Refusal) else "IO_ERROR"),file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
