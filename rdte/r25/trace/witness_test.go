package trace
import (
 "crypto/ed25519"
 "crypto/sha256"
 "encoding/hex"
 "strings"
 "testing"
)
const fixtureContext="generated-workset-BTSE-R26-20261211"
func fixtureRoot()string{h:=sha256.Sum256([]byte("generated-root-r26"));return "sha256:"+hex.EncodeToString(h[:])}
func fixtureKeys()(map[string]ed25519.PrivateKey,map[string]ed25519.PublicKey){
 priv:=map[string]ed25519.PrivateKey{};pub:=map[string]ed25519.PublicKey{}
 // PUBLIC TEST FIXTURE SEEDS, NEVER USE FOR REAL AUTHORITY.
 for _,plane:=range []string{"BCE","BTSE","HLIB","RESOURCE"}{
  seed:=sha256.Sum256([]byte("DO-NOT-USE-R26-FIXTURE-SIGNER:"+plane));private:=ed25519.NewKeyFromSeed(seed[:])
  priv[plane]=private;pub[plane]=private.Public().(ed25519.PublicKey)
 }
 return priv,pub
}
func makeFixture(terminal string)[]Event{
 out:=make([]Event,8)
 for i:=range out{
  e:=Event{ID:"event-"+string(rune('0'+i)),Kind:kinds[i],Plane:planes[i],TraceID:"r26-generated-only",Target:"fixture-target",Manifest:"sha256:fixture",Access:"descriptor",Epoch:1}
  if i>0{e.Parent=out[i-1].ID;e.Budget=16384}
  if i>=2{e.Subject="fixture-subject"}
  if i>=3{e.Grant="fixture-grant"}
  if i>=5{e.Charge=8133;e.Outcome=terminal;if terminal=="COMMITTED"{e.Evidence="sha256:generated-piece"}}
  if i==7{e.Statement="SOURCE_CLAIM"}
  out[i]=e
 }
 return out
}
func signFixture(events []Event,context,root string,keys map[string]ed25519.PrivateKey)[]SignedEvent{
 out:=make([]SignedEvent,len(events));prev:=root
 for i,e:=range events{
  item:=SignedEvent{Context:context,PreviousDigest:prev,Event:e}
  data,err:=bytesToSign(item);if err!=nil{panic(err)}
  sig:=ed25519.Sign(keys[e.Plane],data)
  item.Signature=hex.EncodeToString(sig)
  out[i]=item;prev=signatureDigest(data,sig)
 }
 return out
}
func TestR26SignedCrossPlaneCommitAndUnknown(t *testing.T){
 pri,pub:=fixtureKeys()
 for _,outcome:=range []string{"COMMITTED","UNKNOWN"}{
  signed:=signFixture(makeFixture(outcome),fixtureContext,fixtureRoot(),pri)
  receipt,err:=VerifySigned(signed,fixtureContext,fixtureRoot(),pub)
  if err!=nil||receipt.Result.Terminal!=outcome||!strings.HasPrefix(receipt.FinalDigest,"sha256:"){
   t.Fatalf("valid signature chain refused %+v %v",receipt,err)
  }
  if receipt.Result.EffectKnown!=(outcome=="COMMITTED"){t.Fatal("unknown promoted")}
 }
 t.Log("R26_WITNESS committed_and_unknown_accepted=true generated_fixture_only=true")
}
func TestR26CrossPlaneAttacksRefused(t *testing.T){
 pri,pub:=fixtureKeys();source:=makeFixture("COMMITTED")
 original:=signFixture(source,fixtureContext,fixtureRoot(),pri)
 mutations:=map[string]func([]SignedEvent){
  "effect-tamper":func(a []SignedEvent){a[5].Event.Charge=20000},
  "scope-tamper":func(a []SignedEvent){a[3].Event.Access="sample"},
  "grant-tamper":func(a []SignedEvent){a[4].Event.Grant="fake"},
  "epoch-tamper":func(a []SignedEvent){a[6].Event.Epoch=2},
  "manifest-tamper":func(a []SignedEvent){a[7].Event.Manifest="other"},
  "context-tamper":func(a []SignedEvent){a[1].Context="other"},
  "parent-digest-tamper":func(a []SignedEvent){a[6].PreviousDigest=fixtureRoot()},
  "signature-tamper":func(a []SignedEvent){a[4].Signature=strings.Repeat("a",128)},
  "signed-identity-replay":func(a []SignedEvent){a[2].Event.Subject="other"},
  "present-unknown-as-committed":func(a []SignedEvent){a[5].Event.Outcome="UNKNOWN"},
  "reordered-steps":func(a []SignedEvent){a[3],a[4]=a[4],a[3]},
  "wrong-plane":func(a []SignedEvent){a[5].Event.Plane="BTSE"},
 }
 for name,change:=range mutations{
  a:=append([]SignedEvent(nil),original...);change(a)
  if _,err:=VerifySigned(a,fixtureContext,fixtureRoot(),pub);err==nil{t.Errorf("forgery accepted: %s",name)}
 }
 if _,err:=VerifySigned(original,"different-workset",fixtureRoot(),pub);err==nil{t.Fatal("cross-workset replay accepted")}
 if _,err:=VerifySigned(original,fixtureContext,strings.Replace(fixtureRoot(),"a","b",1),pub);err==nil{t.Fatal("wrong root replay accepted")}
 swapped:=map[string]ed25519.PublicKey{}
 for k,v:=range pub{swapped[k]=v}
 swapped["RESOURCE"]=pub["BTSE"]
 if _,err:=VerifySigned(original,fixtureContext,fixtureRoot(),swapped);err==nil{t.Fatal("wrong trusted resource key accepted")}
 if _,err:=VerifySigned(original[:7],fixtureContext,fixtureRoot(),pub);err==nil{t.Fatal("partial chain accepted")}
 t.Logf("R26_WITNESS mutations=%d plus_workset_root_trust_and_truncation_negative=4",len(mutations))
}
func TestR26FullyResignedSemanticCorruptionStillRejected(t *testing.T){
 pri,pub:=fixtureKeys();bad:=makeFixture("UNKNOWN");bad[7].Statement="MEASURED"
 signed:=signFixture(bad,fixtureContext,fixtureRoot(),pri)
 if _,err:=VerifySigned(signed,fixtureContext,fixtureRoot(),pub);err==nil{t.Fatal("valid signatures overcame semantic denial")}
 bad=makeFixture("COMMITTED");bad[5].Charge=16385
 signed=signFixture(bad,fixtureContext,fixtureRoot(),pri)
 if _,err:=VerifySigned(signed,fixtureContext,fixtureRoot(),pub);err==nil{t.Fatal("valid signature allowed overbudget effect")}
 t.Log("R26_WITNESS signatures_not_equivalent_to_authority=true")
}
