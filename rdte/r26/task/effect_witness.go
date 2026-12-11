// R37 research: bind the output of the existing verified-piece worker to an
// unsigned resource EFFECT envelope for the already-qualified trace package.
//
// This is not a native RESOURCE signature, independent gateway observation,
// HLIB certificate attestation, or claim that a real network transfer occurred.
// Signing/verification authority MUST remain externally owned.
package task
import (
 "context"
 "errors"
 "strings"
 trace "../../r25/trace"
)
var ErrUnwitnessedEffect=errors.New("R37 verified resource effect/receipt mismatch")
func boundedID(x string)bool{
 if x==""||len(x)>128{return false}
 for _,r:=range x {if r<=32 || r==127{return false}}
 return true
}
func(t *PieceTask)EffectFromVerified(ctx context.Context,spec Spec,receipt PieceReceipt,traceID,parentID,eventID string)(trace.Event,error){
 if t==nil||t.Store==nil||t.Admit==nil||!validSpec(spec)||
  !boundedID(traceID)||!boundedID(parentID)||!boundedID(eventID)||
  traceID==eventID||eventID==parentID {
  return trace.Event{},ErrUnwitnessedEffect
 }
 r,err:=t.Store.Status(spec)
 if err!=nil{return trace.Event{},err}
 if err=t.Admit.Check(ctx,spec);err!=nil{return trace.Event{},ErrAuthority}
 if r.State!="VERIFIED"||r.Spec!=spec||r.Digest==""||
  len(r.Digest)!=64||!validHex(r.Digest)||r.ChargedBytes<=0||
  r.ChargedBytes>spec.HardBytes||receipt.RequestID!=spec.RequestID||
  receipt.Target!=spec.Scope.Target||receipt.Manifest!=spec.Scope.Manifest||
  receipt.Epoch!=spec.Scope.Epoch||receipt.FileIndex<0||receipt.Offset<0||
  receipt.Length<=0||receipt.Length>4096||
  receipt.VerifiedPieceBytes!=r.ChargedBytes||
  !receipt.VerifiedRangeOnly||receipt.CompleteTorrent||
  !strings.EqualFold(receipt.FileSHA256,r.Digest)||
  len(receipt.SelectedPieces)==0 {
  return trace.Event{},ErrUnwitnessedEffect
 }
 return trace.Event{
  ID:eventID,Parent:parentID,Kind:"EFFECT",Plane:"RESOURCE",TraceID:traceID,
  Target:spec.Scope.Target,Manifest:spec.Scope.Manifest,Access:spec.Scope.Access,
  Epoch:spec.Scope.Epoch,Subject:spec.Scope.Subject,Grant:spec.Scope.Grant,
  Budget:spec.HardBytes,Charge:r.ChargedBytes,
  Evidence:"sha256:"+r.Digest,Outcome:"COMMITTED",
 },nil
}
