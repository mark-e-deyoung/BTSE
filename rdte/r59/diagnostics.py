"""Read-only diagnostic projection of the exact R58 hosted fixture receipts.

No runtime client, browser control, credentials, command execution, live
collection, provider registration or admission. A consistent historical
receipt is not a trusted native attempt or proof of policy enforcement.
"""
from pathlib import Path
import argparse
import hashlib
import html
import io
import json
import re
import zipfile

HEAD = "d5b8d5384c078c6cbebd5ec48f4919b1cc5e1352"
IMAGE = "sha256:498074d85c9f050b0551fcc221ccd75f9e5c15855510640ffd2e1bc65ba0973c"
ARCHIVE = "d950cd6210b22c41a0483c45daff402d21cf71015ac6a4ee8123e1a1e94863fc"
SOURCE = "13f4591386148c39e1df92b728f45ff696c4371e"
RUN = 48769466886
LIMIT = 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}")
REQUEST = "r42-generated-request"
TASKS = {"prepare.json": "QUEUED", "duplicate.json": "QUEUED",
         "reopened.json": "QUEUED", "after-refusal.json": "QUEUED",
         "cancelled.json": "CANCELLED", "terminal-reopened.json": "CANCELLED"}
JOURNALS = {f"journal-{stage}-{phase}.txt" for stage in
            ("before", "after-refusal", "after-cleanup") for phase in ("queued", "cancelled")}
KERNEL_MEMBERS = set(TASKS) | JOURNALS | {
    "abrupt-exit-cancelled.txt", "abrupt-exit-queued.txt", "binding.json",
    "container.log", "health.json", "import.txt", "isolation.txt", "kernel.json",
    "observer-tools.txt", "refused.json", "refused.stderr", "result.txt",
    "retirement.json", "runtime.json", "socket-cancelled.json", "socket-queued.json",
    "stale-refusal-cancelled.txt", "stale-refusal-queued.txt", "verifier-source.txt",
}
SPECS = {
    "kernel": (16515720792, "a9bfc2b85929f90f83a48ac23127fab7715b761f344d7126dc62d39bfcbc13bb",
               KERNEL_MEMBERS, "verifier-source.txt"),
    "regression": (16514278006, "d445851b88f6d24db7ba47769e2499e5527034dee4a7ee1e5b6170551b024f31",
                   {"scope.txt", "source.txt", "tests.txt"}, "source.txt"),
}
CONSISTENT, UNKNOWN, CONFLICT = "RECORDED_CONSISTENT", "UNKNOWN", "EVIDENCE_CONFLICT"

def require(ok, code):
    if not ok:
        raise ValueError(code)

def strict_equal(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(strict_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(strict_equal(x, y) for x, y in zip(a, b))
    return a == b

def match(row, wanted):
    return type(row) is dict and all(k in row and strict_equal(row[k], v) for k, v in wanted.items())

def unique(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "DUPLICATE_JSON")
        out[key] = value
    return out

def bad_constant(_):
    raise ValueError("NONFINITE_JSON")

def decode(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=bad_constant)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def load_exact(kind, path):
    """Fixed archive identities, bounded reads, no extraction or raw log output."""
    if path is None:
        return None, "RECEIPT_NOT_SUPPLIED"
    _, expected, names, source_file = SPECS[kind]
    try:
        require(path.is_file() and not path.is_symlink(), "INPUT_NOT_REGULAR")
        with path.open("rb") as f:
            raw = f.read(LIMIT+1)
        require(len(raw) <= LIMIT and digest(raw) == expected, "ARCHIVE_IDENTITY_MISMATCH")
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            entries = z.infolist()
            require(len(entries) == len(names) and {e.filename for e in entries} == names, "ARCHIVE_INVENTORY")
            require(all(not e.is_dir() and 0 <= e.file_size <= LIMIT for e in entries)
                    and sum(e.file_size for e in entries) <= LIMIT, "ARCHIVE_BOUND")
            require(z.testzip() is None, "ARCHIVE_CRC")
            result = {e.filename:z.read(e) for e in entries}
        require(result[source_file].decode("utf-8").strip() == HEAD, "SOURCE_MISMATCH")
        return result, None
    except (OSError, ValueError, UnicodeError, zipfile.BadZipFile):
        return None, "RECEIPT_REJECTED"

def evaluate(host, regression, host_error=None, regression_error=None):
    """Pure semantic comparison; caller-supplied rows are not authenticated."""
    rows = []
    def add(sensor, state, reason, priority, required, scope):
        rows.append({"sensor":sensor,"state":state,"reason":reason,
                     "priority":priority,"required":required,"scope":scope})
    def check(sensor, fn):
        if host is None:
            add(sensor, CONFLICT if host_error=="RECEIPT_REJECTED" else UNKNOWN,
                host_error or "RECEIPT_NOT_SUPPLIED","P0",True,"HOSTED")
            return
        try:
            ok = fn()
        except (ValueError, KeyError, TypeError, UnicodeError, AttributeError):
            ok = False
        add(sensor, CONSISTENT if ok else CONFLICT,
            "MATCH" if ok else "SEMANTIC_MISMATCH","P0",True,"HOSTED")

    def get(name):
        return decode(host[name])

    check("TRANSPORT", lambda: match(get("binding.json"), {
        "classification":"PREPARED_NOT_ADMITTED","format":"closed-docker",
        "parent_source":SOURCE,"selected_archive_sha256":ARCHIVE,"image_id":IMAGE,
        "projection_artifact":16513025776,"native_executed":False,
        "provider_admitted":False,"production_ready":False}))
    def application():
        if not match(get("health.json"), {"status":"RUNNING_LOCAL_CONTROL_ONLY",
                  "acquisition_api":False,"production_ready":False}):
            return False
        for name,state in TASKS.items():
            task = get(name)
            if not match(task, {"http_status":200,"request_id":REQUEST,"state":state}):
                return False
            if name in ("prepare.json","duplicate.json") and not match(
                task,{"acquired_bytes":0,"implicit_acquisition":False,"attempt":0}):
                return False
            if name in ("reopened.json","after-refusal.json","terminal-reopened.json") and not match(
                task,{"verified_piece_bytes":0,"range_digest":"","attempt":0}):
                return False
        return match(get("refused.json"), {"error":"UNAUTHENTICATED","http_status":401,"retry_automatically":False})
    check("TASK_LIFECYCLE", application)

    def recovery():
        journal_ids = []
        for phase in ("queued","cancelled"):
            if host["abrupt-exit-"+phase+".txt"].strip()!=b"137" or host["stale-refusal-"+phase+".txt"].strip()!=b"79":
                return False
            hashes = []
            for stage in ("before","after-refusal","after-cleanup"):
                # Only compare the digest, never disclose the host path.
                words=host[f"journal-{stage}-{phase}.txt"].decode("utf-8").split()
                if len(words)!=2 or not HEX.fullmatch(words[0]):
                    return False
                hashes.append(words[0])
            if len(set(hashes))!=1:
                return False
            journal_ids.append(hashes[0])
        return journal_ids[0]!=journal_ids[1]
    check("RECOVERY_JOURNAL", recovery)
    check("DAEMON_CONFIGURATION", lambda: match(get("runtime.json"), {
        "classification":"HOSTED_DAEMON_READBACK_NOT_NATIVE","image_id":IMAGE,
        "running":True,"user":"10001:10001","network_mode":"none","read_only_root":True,
        "privileged":False,"cap_drop":["ALL"],"cap_add":[],"no_new_privileges_configured":True,
        "memory_bytes":134217728,"pids_limit":64,"published_ports":0,"other_mounts":0,
        "owned_state_mount_rw":True,"kernel_effects_proven":False,"native_executed":False}))

    def kernel():
        k = get("kernel.json")
        d = get("runtime.json")
        if not match(k, {"classification":"HOSTED_KERNEL_READBACK_NOT_NATIVE","image_id":IMAGE,
                    "identity_stable":True,"native_executed":False,"provider_admitted":False,
                    "production_ready":False,"network_egress_effect_proven":False,
                    "seccomp_policy_proven":False,"namespace_separate":{"mnt":True,"net":True,"pid":True},
                    "mounts":{"root_mount_read_only":True,"state_mount_writable":True},
                    "status":{"uid":10001,"gid":10001,"supplementary_groups_limited":True,
                              "no_new_privileges":True,"capability_sets_empty":True,"seccomp_filter_mode":True}}):
            return False
        if not isinstance(k.get("container_occurrence_sha256"),str) or not HEX.fullmatch(k["container_occurrence_sha256"]):
            return False
        c = k["cgroup"]
        if not match(c, {"memory_max_bytes":134217728,"pids_max":64,"sample_is_peak":False}):
            return False
        for value,maximum in (("memory_current_bytes","memory_max_bytes"),("pids_current","pids_max")):
            if type(c.get(value)) is not int or not 0<c[value]<=c[maximum]:
                return False
        return match(d, {"memory_bytes":c["memory_max_bytes"],"pids_limit":c["pids_max"],
                        "user":"10001:10001","read_only_root":True,"network_mode":"none"})
    check("KERNEL_CORRELATION", kernel)
    check("FIXTURE_RETIREMENT", lambda: match(get("retirement.json"), {
        "classification":"HOSTED_FIXTURE_RETIREMENT_NOT_NATIVE","container_absent":True,
        "state_absent":True,"tag_absent":True,"image_absent":True,"native_executed":False,
        "global_cleanup_proven":False}))

    if regression is None:
        add("CONTRACT_REGRESSION", CONFLICT if regression_error=="RECEIPT_REJECTED" else UNKNOWN,
            regression_error or "RECEIPT_NOT_SUPPLIED","P0",True,"HOSTED")
    else:
        try:
            log=regression["tests.txt"].decode("utf-8")
            count=len(re.findall(r"^test_.* \.\.\. ok$",log,re.M))
            ok=(count==34 and re.search(r"^Ran 34 tests in ",log,re.M) is not None
                and log.rstrip().endswith("\nOK")
                and regression["scope.txt"].strip()==b"SYNTHETIC_CONTRACTS_ONLY; native/apply NOT_RUN")
        except (KeyError,UnicodeError,TypeError):
            ok=False
        add("CONTRACT_REGRESSION",CONSISTENT if ok else CONFLICT,
            "MATCH" if ok else "SEMANTIC_MISMATCH","P0",True,"HOSTED")

    # Historical R58 does not contain authenticated per-sensor native attempt
    # context or the missing effect evidence. Never infer these from a green run.
    for sensor,reason in (
        ("TRUSTED_ATTEMPT_BINDING","INDEPENDENT_NATIVE_CONTEXT_REQUIRED"),
        ("NATIVE_INGRESS","NATIVE_TRANSPORT_NOT_OBSERVED"),
        ("NATIVE_RUNTIME_EFFECT","NATIVE_EFFECT_NOT_OBSERVED"),
        ("NATIVE_STORAGE_RETIREMENT","NATIVE_RETIREMENT_NOT_OBSERVED"),
        ("NATIVE_RESOURCE_HEALTH","NATIVE_RESOURCE_NOT_OBSERVED"),
        ("NATIVE_PROVIDER_ADMISSION","SEPARATE_AUTHORITY_REQUIRED")):
        add(sensor,UNKNOWN,reason,"P0",True,"NATIVE")
    for sensor,reason in (
        ("CRE_GUEST_OBSERVATION","OPTIONAL_DIAGNOSTIC_NOT_COLLECTED"),
        ("BROWSER_UI_PARITY","OPTIONAL_DIAGNOSTIC_NOT_COLLECTED"),
        ("TERMINAL_PROGRESS","OPTIONAL_DIAGNOSTIC_NOT_COLLECTED")):
        add(sensor,UNKNOWN,reason,"P1",False,"DIAGNOSTIC")

    mandatory_host=[x for x in rows if x["scope"]=="HOSTED"]
    if any(x["state"]==CONFLICT for x in mandatory_host):
        overall="REVIEW_RECORDED_EVIDENCE"
    elif any(x["state"]==UNKNOWN for x in mandatory_host):
        overall="INCOMPLETE_RECORDED_EVIDENCE"
    else:
        overall="RECORDED_EVIDENCE_CONSISTENT_NOT_ADMITTED"
    next_checks=[x["sensor"] for x in rows if x["required"] and x["state"]!=CONSISTENT]
    optional=[x["sensor"] for x in rows if not x["required"] and x["state"]==UNKNOWN]
    return {"schema":"btse-r59-diagnostic-report/v1","classification":overall,
            "historical_run_id":RUN,"historical_source":HEAD,"rows":rows,
            "required_followup":next_checks,"optional_diagnostics":optional,
            "native_executed":False,"provider_admitted":False,"production_ready":False,
            "apply_authorized":False,"automatic_actions_allowed":False,
            "capture_provenance_authenticated":False}

def report(host_path, regression_path):
    host, herror=load_exact("kernel",host_path)
    regression, rerror=load_exact("regression",regression_path)
    out=evaluate(host,regression,herror,rerror)
    out["artifact_references"]={
        kind:{"id":spec[0],"sha256":spec[1],
              "exact_bytes_verified":(host is not None if kind=="kernel" else regression is not None)}
        for kind,spec in SPECS.items()}
    return out

# Stable status and sensor codes are identical for all audiences. Localized
# column labels do not change the report or authorize a different action.
LABELS={
    "en":("Diagnostic evidence","Sensor","State","Reason","Scope","Required","yes","no"),
    "de":("Diagnosebelege","Sensor","Status","Grund","Geltungsbereich","Erforderlich","ja","nein"),
    "th":("หลักฐานการวินิจฉัย","เซนเซอร์","สถานะ","เหตุผล","ขอบเขต","จำเป็น","ใช่","ไม่"),
}
def terminal(out,lang):
    title,*headers,yes,no=LABELS[lang]
    lines=[title+" | "+out["classification"],"\t".join(headers)]
    for row in out["rows"]:
        lines.append("\t".join([row["sensor"],row["state"],row["reason"],row["scope"],yes if row["required"] else no]))
    return "\n".join(lines)+"\n"

def web_view(out,lang):
    title,*headers,yes,no=LABELS[lang]
    e=html.escape
    parts=['<!doctype html><html lang="'+lang+'"><meta charset="utf-8"><title>'+e(title)+'</title>',
           '<body><main><h1>'+e(title)+'</h1><p>'+e(out["classification"])+'</p>',
           '<table><caption>'+e(title)+'</caption><thead><tr>']
    parts+=['<th scope="col">'+e(h)+'</th>' for h in headers]
    parts+=['</tr></thead><tbody>']
    for row in out["rows"]:
        cells=[row["sensor"],row["state"],row["reason"],row["scope"],yes if row["required"] else no]
        parts.append('<tr><th scope="row">'+e(cells[0])+'</th>'+''.join('<td>'+e(c)+'</td>' for c in cells[1:])+'</tr>')
    parts+=['</tbody></table><p>apply_authorized=false; automatic_actions_allowed=false</p></main></body></html>']
    return "\n".join(parts)+"\n"

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("--kernel",type=Path)
    a.add_argument("--regression",type=Path)
    a.add_argument("--out",type=Path,required=True)
    x=a.parse_args()
    out=report(x.kernel,x.regression)
    x.out.mkdir(mode=0o700,exist_ok=False)
    (x.out/"diagnostics.json").write_text(json.dumps(out,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    for lang in LABELS:
        (x.out/("diagnostics-"+lang+".txt")).write_text(terminal(out,lang),encoding="utf-8")
        (x.out/("diagnostics-"+lang+".html")).write_text(web_view(out,lang),encoding="utf-8")
    print(out["classification"])
    return 0 if out["classification"]=="RECORDED_EVIDENCE_CONSISTENT_NOT_ADMITTED" else 2

if __name__=="__main__":
    raise SystemExit(main())
