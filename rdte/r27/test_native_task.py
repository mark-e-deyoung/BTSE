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

def command(directory,operation,*,scope=None,spec=None,attempt=0,data=b"",charge=0,plan=None,piece_index=None,piece_data=b"",ok=True):
    q={"Operation":operation}
    if scope is not None:q["Scope"]=scope
    if spec is not None:q["Spec"]=spec
    if attempt:q["Attempt"]=attempt
    if data:q["DataBase64"]=base64.b64encode(data).decode("ascii")
    if charge:q["ChargedBytes"]=charge
    if plan is not None:q["Plan"]=plan
    if piece_index is not None:q["PieceIndex"]=piece_index
    if piece_data:q["PieceBase64"]=base64.b64encode(piece_data).decode("ascii")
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
        state={"fetches":0,"charged_bytes":0,"native_pieces":{}}
        def patched(service,manifest,original_fetch):
            target=manifest["target"];digest=manifest["manifest_sha256"]
            scope={"Subject":"bce-fixture-client","Target":target,"Manifest":digest,
                   "Access":"descriptor","Grant":"generated-internal-grant","Epoch":1}
            # Reconstruct the generated v1 metadata's complete piece hashes. The
            # actual native peer independently verifies this pinned same-target info.
            names,parts=r24.prior.fixture("separated")
            parts=[parts[1],r24.NFO,parts[2]]
            generated=b"".join(parts)
            expected_hashes=[hashlib.sha1(generated[i:i+r24.P]).hexdigest()
                             for i in range(0,len(generated),r24.P)]
            plan={"Scope":scope,"FileIndex":1,"FileSizes":[len(x) for x in parts],
                  "PieceLength":r24.P,"PieceSHA1":expected_hashes,
                  "Offset":0,"Length":len(r24.NFO)}
            # Canonical field insertion order matches Go json.Marshal(PiecePlan).
            plan_sha=hashlib.sha256(json.dumps(plan,separators=(",",":")).encode()).hexdigest()
            spec={"Scope":scope,"RequestID":"R28-native-generated-01",
                  "PlanHash":plan_sha,"HardBytes":r24.P}
            first=command(journal,"prepare-piece",spec=spec,plan=plan)["record"]
            assert first["State"]=="QUEUED"
            # Metadata and descriptor candidate discovery have no implicit peer fetch.
            state.update(scope=scope,spec=spec,manifest=manifest,plan=plan)
            def guarded_fetch(selected,file_index,off,length):
                assert file_index==1 and off==0 and length==len(r24.NFO)
                assert state["fetches"]==0, "unexpected second native transfer"
                output=original_fetch(selected,file_index,off,length)
                # The native R24 fetch independently proves the libtorrent
                # payload counter, selected piece hashes, and zero implicit fetch.
                total=sum(x["size"] for x in manifest["files"])
                expected=sum(min(r24.P,total-i*r24.P) for i in selected)
                assert expected==len(r24.NFO)+8044
                assert len(selected)==1
                piece_index=next(iter(selected))
                assert piece_index in state["native_pieces"]
                closed=state["native_pieces"][piece_index]
                assert len(closed)==expected
                response=command(journal,"execute-piece",spec=spec,plan=plan,
                                 piece_index=piece_index,piece_data=closed)
                go_verified=base64.b64decode(response["content_base64"])
                proof=response["receipt"]
                assert go_verified==output==r24.NFO
                assert proof["VerifiedPieceBytes"]==expected and proof["SelectedPieces"]==[piece_index]
                assert proof["VerifiedRangeOnly"] is True and proof["CompleteTorrent"] is False
                verified=command(journal,"status",spec=spec)["record"]
                assert verified["State"]=="VERIFIED"
                assert verified["ChargedBytes"]==expected
                assert verified["Digest"]==hashlib.sha256(output).hexdigest()
                state["fetches"]+=1
                state["charged_bytes"]=expected
                return output
            original(service,manifest,guarded_fetch)
        r24.r20.Service.__init__=patched
        original_store=r24.VerifiedStore
        class RecordedVerifiedStore(original_store):
            def admit(self,index,piece):
                # Called only by the R24 actual native read_piece SHA1 verifier.
                state["native_pieces"][index]=bytes(piece)
                return super().admit(index,piece)
        r24.VerifiedStore=RecordedVerifiedStore
        try:
            # Native libtorrent v1 hash-only BEP9 metadata, generated actual seeder,
            # verified short piece, actual pinned BCE server+CLI, replay/denials.
            r24.NativeComposition("test_actual_bce_descriptor").test_actual_bce_descriptor()
        finally:
            r24.r20.Service.__init__=original
            r24.VerifiedStore=original_store
        assert state["fetches"]==1,"native transfer not composed"
        spec=state["spec"]
        result=command(journal,"status",spec=spec)["record"]
        assert result["State"]=="VERIFIED" and result["ChargedBytes"]==state["charged_bytes"]
        again=command(journal,"prepare-piece",spec=spec,plan=state["plan"])["record"]
        assert again==result,"identical request changed terminal journal"
        adversarial=dict(spec)
        adversarial["Scope"]=dict(spec["Scope"],Subject="other-client")
        assert "authorization" in command(journal,"status",spec=adversarial,ok=False).lower()
        next_scope=dict(spec["Scope"],Epoch=2,Grant="generated-rotated-grant")
        command(journal,"grant",scope=next_scope)
        assert "authorization" in command(journal,"status",spec=spec,ok=False).lower()
        print("R28_NATIVE_PIECE_JOURNAL "+json.dumps({
            "native_libtorrent":True,"actual_bce_cli":True,"go_verified_piece_engine":True,"generated_peer_only":True,
            "manifest_files":len(state["manifest"]["files"]),
            "explicit_native_transfers":state["fetches"],"implicit_transfers":0,
            "nfo_bytes":len(r24.NFO),"verified_piece_closure_bytes":state["charged_bytes"],
            "durable_state":"VERIFIED","cross_subject_read_denied":True,
            "replay_transfer_count":1,"revoked_verified_read_denied":True,
            "whole_torrent":False
        },sort_keys=True),flush=True)

if __name__=="__main__":exercise()
