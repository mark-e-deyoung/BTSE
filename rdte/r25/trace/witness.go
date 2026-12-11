package trace

// R26 generated-fixture signed envelope. NOT native HLIB trust, real gateway or
// resource signer, authenticated resource effects or production acceptance.
import (
 "crypto/ed25519"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
)
const witnessDomain="BTSE-R26-CROSSPLANE-WITNESS-v1\x00"
type SignedEvent struct {
 Context string
 PreviousDigest string
 Event Event
 Signature string
}
type WitnessResult struct {Result Result; FinalDigest string}
type payload struct {
 Domain string
 Context string
 PreviousDigest string
 Event Event
}
func bytesToSign(e SignedEvent)([]byte,error){
 return json.Marshal(payload{Domain:witnessDomain,Context:e.Context,PreviousDigest:e.PreviousDigest,Event:e.Event})
}
func signatureDigest(message,signature []byte)string{
 h:=sha256.New()
 h.Write([]byte("BTSE-R26-COMPLETE-ENVELOPE-v1\x00"));h.Write(message);h.Write(signature)
 return "sha256:"+hex.EncodeToString(h.Sum(nil))
}
// VerifySigned composes the R25 structural validator with role-keyed Ed25519
// signatures and hash-linked envelopes bound to an external pinned workset root.
// The test trust registry does not constitute a real HLIB grant or resource proof.
func VerifySigned(events []SignedEvent,contextID,rootDigest string,trust map[string]ed25519.PublicKey)(WitnessResult,error){
 if contextID==""||len(rootDigest)!=71||rootDigest[:7]!="sha256:"{
  return WitnessResult{},errors.New("missing or invalid workset root")
 }
 if _,err:=hex.DecodeString(rootDigest[7:]);err!=nil{return WitnessResult{},err}
 if len(events)!=len(kinds){return WitnessResult{},errors.New("incomplete signed evidence")}
 prev:=rootDigest;plain:=make([]Event,len(events))
 for i,e:=range events{
  if e.Context!=contextID||e.PreviousDigest!=prev{return WitnessResult{},fmt.Errorf("replay/ancestry mismatch at %d",i)}
  key,ok:=trust[e.Event.Plane]
  if !ok||len(key)!=ed25519.PublicKeySize{return WitnessResult{},fmt.Errorf("unknown plane signer at %d",i)}
  sig,err:=hex.DecodeString(e.Signature)
  if err!=nil||len(sig)!=ed25519.SignatureSize{return WitnessResult{},fmt.Errorf("malformed signature at %d",i)}
  data,err:=bytesToSign(e);if err!=nil{return WitnessResult{},err}
  if !ed25519.Verify(key,data,sig){return WitnessResult{},fmt.Errorf("signature refused at %d",i)}
  plain[i]=e.Event;prev=signatureDigest(data,sig)
 }
 result,err:=Validate(plain);if err!=nil{return WitnessResult{},err}
 return WitnessResult{Result:result,FinalDigest:prev},nil
}
