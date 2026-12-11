"""R27 actual native peer -> BCE CLI -> R26 durable journal composition.

All content, identities and keys are generated. Only a loopback-only Linux network
namespace is used, no external peer or provider network, and no real HLIB grant.
"""
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"r24"))
import test_descriptor_composition as r24

def command(directory,operation,*,scope=None,spec=None,attempt=0,data=b"",charge=0,ok=True):
    q={"Operation":operation}
    if scope is not None:q["Scope"]=scope
    if spec is not None:q["Spec"]=spec
    if attempt:q["Attempt"]=attempt
    if data:q["DataBase64"]=base64.b64encode(data).decode("ascii")
    if charge:q["ChargedBytes"]=charge
    p=subprocess.run(["./bin/journalctl",str(directory)],input=json.dumps(q),text=True,
                     capture_output=True,timeout=25)
    if ok and p.returncode!=0:raise AssertionError(operation+" failed: "+p.stderr)
    if not ok:
        assert p.returncode!=0,(operation,p.stdout)
        return p.stderr.strip()
    return json.loads(p.stdout)

def exercise():
    original=r24.r20.Service.__init__
    with tempfile.TemporaryDirectory() as d:
        journal=Path(d)/"task-journal"
        state={"fetches":0,"charged_bytes":0}
        def patched(service,manifest,original_fetch):
            target=manifest["target"];digest=manifest["manifest_sha256"]
            scope={"Subject":"bce-fixture-client","Target":target,"Manifest":digest,
                   "Access":"descriptor","Grant":"generated-internal-grant","Epoch":1}
            plan={"target":target,"manifest_sha256":digest,"file_index":1,
                  "offset":0,"length":len(r24.NFO),"max_piece_bytes":r24.P,
                  "epoch":1}
            plan_sha=hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(",",":")).encode()).hexdigest()
            spec={"Scope":scope,"RequestID":"R27-native-generated-01",
                  "PlanHash":plan_sha,"HardBytes":r24.P}
            command(journal,"grant",scope=scope)
            first=command(journal,"submit",spec=spec)["record"]
            assert first["State"]=="QUEUED"
            # Metadata and descriptor candidate discovery have no implicit peer fetch.
            state.update(scope=scope,spec=spec,manifest=manifest)
            def guarded_fetch(selected,file_index,off,length):
                assert file_index==1 and off==0 and length==len(r24.NFO)
                assert state["fetches"]==0, "unexpected second native transfer"
                attempt=command(journal,"claim",spec=spec)["attempt"]
                assert attempt==1
                output=original_fetch(selected,file_index,off,length)
                # Independent pre-calculation of the exact selected full-piece closure.
                total=sum(x["size"] for x in manifest["files"])
                expected=sum(min(r24.P,total-i*r24.P) for i in selected)
                # R24 native fixture checks its peer-status payload counter equals
                # this closure, and independently hashes every returned piece.
                assert expected==len(r24.NFO)+8044
                command(journal,"finish",spec=spec,attempt=attempt,data=output,charge=expected)
                verified=command(journal,"status",spec=spec)["record"]
                assert verified["State"]=="VERIFIED"
                assert verified["ChargedBytes"]==expected
                assert verified["Digest"]==hashlib.sha256(output).hexdigest()
                state["fetches"]+=1
                state["charged_bytes"]=expected
                return output
            original(service,manifest,guarded_fetch)
        r24.r20.Service.__init__=patched
        try:
            # Native libtorrent v1 hash-only BEP9 metadata, generated actual seeder,
            # verified short piece, actual pinned BCE server+CLI, replay/denials.
            r24.NativeComposition("test_actual_bce_descriptor").test_actual_bce_descriptor()
        finally:
            r24.r20.Service.__init__=original
        assert state["fetches"]==1,"native transfer not composed"
        spec=state["spec"]
        result=command(journal,"status",spec=spec)["record"]
        assert result["State"]=="VERIFIED" and result["ChargedBytes"]==state["charged_bytes"]
        again=command(journal,"submit",spec=spec)["record"]
        assert again==result,"identical request changed terminal journal"
        adversarial=dict(spec)
        adversarial["Scope"]=dict(spec["Scope"],Subject="other-client")
        assert "authorization" in command(journal,"status",spec=adversarial,ok=False).lower()
        next_scope=dict(spec["Scope"],Epoch=2,Grant="generated-rotated-grant")
        command(journal,"grant",scope=next_scope)
        assert "authorization" in command(journal,"status",spec=spec,ok=False).lower()
        print("R27_NATIVE_JOURNAL "+json.dumps({
            "native_libtorrent":True,"actual_bce_cli":True,"generated_peer_only":True,
            "manifest_files":len(state["manifest"]["files"]),
            "explicit_native_transfers":state["fetches"],"implicit_transfers":0,
            "nfo_bytes":len(r24.NFO),"verified_piece_closure_bytes":state["charged_bytes"],
            "durable_state":"VERIFIED","cross_subject_read_denied":True,
            "replay_transfer_count":1,"revoked_verified_read_denied":True,
            "whole_torrent":False
        },sort_keys=True),flush=True)

if __name__=="__main__":exercise()
