package task

// R37 proof-composition fixture with PUBLIC test signing seeds only.
// The test additionally shows that a fully resigned fictitious resource event
// can pass a structural validator, so native resource signer custody remains
// mandatory before production evidence acceptance.
import (
 "context"
 "crypto/ed25519"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "testing"
 trace "../../r25/trace"
)
func r37FixtureKeys()(map[string]ed25519.PrivateKey,map[string]ed25519.PublicKey){
 priv:=map[string]ed25519.PrivateKey{}
 pub:=map[string]ed25519.PublicKey{}
 for _,plane:=range []string{"BCE","BTSE","HLIB","RESOURCE"}{
  seed:=sha256.Sum256([]byte("DO-NOT-USE-R37-GENERATED-KEY:"+plane))
  private:=ed25519.NewKeyFromSeed(seed[:])
  priv[plane]=private;pub[plane]=private.Public().(ed25519.PublicKey)
 }
 return priv,pub
}
func r37Events(spec Spec,effect trace.Event)[]trace.Event{
 kinds:=[]string{"OBSERVATION","PLAN","IDENTITY","ADMISSION","FENCE","EFFECT","RECEIPT","PRESENTATION"}
 planes:=[]string{"BCE","BTSE","HLIB","BTSE","RESOURCE","RESOURCE","BTSE","BCE"}
 events:=make([]trace.Event,8)
 for i:=range events{
  e:=trace.Event{
   ID:fmt.Sprintf("r37-event-%d",i),Kind:kinds[i],Plane:planes[i],
   TraceID:effect.TraceID,Target:spec.Scope.Target,Manifest:spec.Scope.Manifest,
   Access:spec.Scope.Access,Epoch:spec.Scope.Epoch,
  }
  if i>0{e.Parent=events[i-1].ID;e.Budget=spec.HardBytes}
  if i>=2{e.Subject=spec.Scope.Subject}
  if i>=3{e.Grant=spec.Scope.Grant}
  if i>=5{e.Charge=effect.Charge;e.Evidence=effect.Evidence;e.Outcome="COMMITTED"}
  if i==7{e.Statement="MEASURED"}
  events[i]=e
 }
 events[5]=effect
 return events
}
func r37Sign(events []trace.Event,contextID,root string,keys map[string]ed25519.PrivateKey)[]trace.SignedEvent{
 prev:=root
 out:=make([]trace.SignedEvent,len(events))
 for i,e:=range events{
  x:=trace.SignedEvent{Context:contextID,PreviousDigest:prev,Event:e}
  message,err:=json.Marshal(struct{
   Domain string
   Context string
   PreviousDigest string
   Event trace.Event
  }{
   Domain:"BTSE-R26-CROSSPLANE-WITNESS-v1\x00",Context:contextID,
   PreviousDigest:prev,Event:e,
  })
  if err!=nil{panic(err)}
  signature:=ed25519.Sign(keys[e.Plane],message)
  x.Signature=hex.EncodeToString(signature)
  out[i]=x
  h:=sha256.New()
  h.Write([]byte("BTSE-R26-COMPLETE-ENVELOPE-v1\x00"))
  h.Write(message);h.Write(signature)
  prev="sha256:"+hex.EncodeToString(h.Sum(nil))
 }
 return out
}
func r37Root()string{h:=sha256.Sum256([]byte("r37-public-generated-workset"));return "sha256:"+hex.EncodeToString(h[:])}
func TestR37ActualVerifiedReceiptBindsSignedCausalProof(t *testing.T){
 p,raw,descriptor:=fixturePlan()
 fence,_:=r32Fixture(p)
 store,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)}
 engine:=PieceTask{Store:store,Admit:fence}
 spec:=specForPiece(p,16384,"r37-piece-proof")
 if _,err=engine.Prepare(context.Background(),spec,p);err!=nil{t.Fatal(err)}
 reader:=&measuredReader{data:raw}
 bytes,receipt,err:=engine.Acquire(context.Background(),spec,p,reader)
 if err!=nil||len(bytes)!=len(descriptor){t.Fatalf("fixture effect not verified: %v",err)}
 effect,err:=engine.EffectFromVerified(context.Background(),spec,p,receipt,
  "r37-generated-trace","r37-event-4","r37-event-5")
 if err!=nil{t.Fatal("actual verified effect was not attributable",err)}
 if effect.Evidence!="sha256:"+receipt.FileSHA256||
  effect.Charge!=receipt.VerifiedPieceBytes||
  effect.Grant!=spec.Scope.Grant||
  effect.Outcome!="COMMITTED"{t.Fatal("effect not exact ledger projection")}
 events:=r37Events(spec,effect)
 private,public:=r37FixtureKeys()
 signed:=r37Sign(events,"r37-generated-context",r37Root(),private)
 validation,err:=trace.VerifySigned(signed,"r37-generated-context",r37Root(),public)
 if err!=nil||validation.Result.ChargedBytes!=receipt.VerifiedPieceBytes||!validation.Result.EffectKnown{
  t.Fatalf("valid generated chain refused %+v %v",validation,err)
 }
 signed[5].Event.Charge++
 if _,err:=trace.VerifySigned(signed,"r37-generated-context",r37Root(),public);err==nil{
  t.Fatal("altered resource charge accepted without resigning")
 }
 t.Logf("R37_LINK issued_range_bytes=%d verified_piece_bytes=%d stages=8 resource_digest_bound=true signed_hash_chain=true tampered_charge_rejected=true generated_signers_only=true",len(bytes),receipt.VerifiedPieceBytes)
}
func TestR37ReceiptPlanAndAuthorityMutationsDenied(t *testing.T){
 p,raw,_:=fixturePlan();fence,src:=r32Fixture(p)
 store,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)}
 engine:=PieceTask{Store:store,Admit:fence}
 spec:=specForPiece(p,16384,"r37-mutations")
 if _,err=engine.Prepare(context.Background(),spec,p);err!=nil{t.Fatal(err)}
 _,receipt,err:=engine.Acquire(context.Background(),spec,p,&measuredReader{data:raw})
 if err!=nil{t.Fatal(err)}
 cases:=map[string]func(*PieceReceipt){
  "digest":func(r *PieceReceipt){r.FileSHA256="0000000000000000000000000000000000000000000000000000000000000000"},
  "piece-charge":func(r *PieceReceipt){r.VerifiedPieceBytes++},
  "scope-target":func(r *PieceReceipt){r.Target="other"},
  "scope-manifest":func(r *PieceReceipt){r.Manifest="sha256:other"},
  "scope-epoch":func(r *PieceReceipt){r.Epoch=2},
  "requested-file":func(r *PieceReceipt){r.FileIndex=0},
  "requested-range":func(r *PieceReceipt){r.Length--},
  "piece-closure":func(r *PieceReceipt){r.SelectedPieces[0]++},
  "whole-torrent-upgrade":func(r *PieceReceipt){r.CompleteTorrent=true},
  "semantic-scope":func(r *PieceReceipt){r.VerifiedRangeOnly=false},
 }
 for name,change:=range cases{
  r:=receipt;r.SelectedPieces=append([]int(nil),receipt.SelectedPieces...)
  change(&r)
  if _,err:=engine.EffectFromVerified(context.Background(),spec,p,r,"r37-generated-trace","parent4","effect5");err==nil{
   t.Errorf("%s forged effect accepted",name)
  }
 }
 wrongPlan:=p;wrongPlan.Offset++
 if _,err:=engine.EffectFromVerified(context.Background(),spec,wrongPlan,receipt,"r37-generated-trace","parent4","effect5");err==nil{
  t.Fatal("unreviewed plan accepted")
 }
 src.changeGrant(func(g *GrantProjection){g.GrantState="REVOKED"})
 if _,err:=engine.EffectFromVerified(context.Background(),spec,p,receipt,"r37-generated-trace","parent4","effect5");err==nil{
  t.Fatal("revoked external authority accepted for receipt projection")
 }
 t.Logf("R37_NEGATIVES receipt_mutations=%d wrong_plan=true post_effect_revocation=true",len(cases))
}
func TestR37FullyResignedFalseTraceRemainsPossibleWithoutNativeSigner(t *testing.T){
 p,raw,_:=fixturePlan();fence,_:=r32Fixture(p)
 store,_:=Open(t.TempDir());engine:=PieceTask{Store:store,Admit:fence}
 spec:=specForPiece(p,16384,"r37-forgery-model")
 if _,err:=engine.Prepare(context.Background(),spec,p);err!=nil{t.Fatal(err)}
 _,receipt,err:=engine.Acquire(context.Background(),spec,p,&measuredReader{data:raw})
 if err!=nil{t.Fatal(err)}
 effect,err:=engine.EffectFromVerified(context.Background(),spec,p,receipt,"r37-generated-trace","r37-event-4","r37-event-5")
 if err!=nil{t.Fatal(err)}
 forged:=effect;forged.Charge=receipt.VerifiedPieceBytes+10
 eventChain:=r37Events(spec,forged)
 priv,pub:=r37FixtureKeys()
 // A signer that controls all role keys can falsely re-sign the entire chain.
 chain:=r37Sign(eventChain,"r37-generated-context",r37Root(),priv)
 if _,err:=trace.VerifySigned(chain,"r37-generated-context",r37Root(),pub);err!=nil{
  t.Fatal("red-team oracle changed; schema validator unexpectedly refused fully re-signed false claim",err)
 }
 if _,err:=engine.EffectFromVerified(context.Background(),spec,p,PieceReceipt{
  RequestID:receipt.RequestID,Target:receipt.Target,Manifest:receipt.Manifest,Epoch:receipt.Epoch,
  FileIndex:receipt.FileIndex,Offset:receipt.Offset,Length:receipt.Length,
  SelectedPieces:receipt.SelectedPieces,VerifiedPieceBytes:forged.Charge,
  FileSHA256:receipt.FileSHA256,VerifiedRangeOnly:true,
 },"r37-generated-trace","r37-event-4","r37-event-5");err==nil{
  t.Fatal("resource ledger join accepted same fully forged charge")
 }
 t.Log("R37_LIMITATION fully_resigned_false_trace_schema_pass=true independent_resource_signer_still_required=true durable_ledger_join_rejects_mismatch=true")
}
