// R68 generated-fixture-only successor approval, not a production HLIB grant.
// No new task scheduler: verified decisions feed the existing R26/R66 journal.
// Signing key is created by the disposable test harness, never kept in source.
package main

import (
 "bytes"
 "crypto/ed25519"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "time"
)
const schema="btse-r68-synthetic-successor/v1"
const maxDecision=4096
var refused=errors.New("R68_UNTRUSTED_OR_AMBIGUOUS_RECOVERY_REFUSED")

type decision struct{
 Schema string `json:"schema"`
 Classification string `json:"classification"`
 Action string `json:"action"`
 PriorRequest string `json:"prior_request"`
 SuccessorRequest string `json:"successor_request"`
 PriorAttempt uint64 `json:"prior_attempt"`
 Epoch uint64 `json:"epoch"`
 ManifestSHA256 string `json:"manifest_sha256"`
 RetirementSHA256 string `json:"retirement_sha256"`
 ExpiresUnix int64 `json:"expires_unix"`
}
type retirement struct{
 Schema string `json:"schema"`
 Classification string `json:"classification"`
 ChildSIGKILL bool `json:"child_sigkill"`
 PiecesObserved int `json:"pieces_observed"`
 TotalPieces int `json:"total_pieces"`
 StageAbsent bool `json:"stage_absent"`
}
type priorStatus struct {
 State string `json:"state"`
 Attempt uint64 `json:"attempt"`
 SyntheticOnly bool `json:"synthetic_only"`
 AuthorityAdmitted bool `json:"authority_admitted"`
 NativeExecuted bool `json:"native_executed"`
 AutoRetryAuthorized bool `json:"auto_retry_authorized"`
}
type output struct{
 Schema string `json:"schema"`
 Classification string `json:"classification"`
 PriorState string `json:"prior_state"`
 PriorAttempt uint64 `json:"prior_attempt"`
 SuccessorState string `json:"successor_state"`
 SuccessorRequest string `json:"successor_request"`
 DecisionSHA256 string `json:"decision_sha256"`
 RetirementSHA256 string `json:"retirement_sha256"`
 SuccessorClaimed bool `json:"successor_claimed"`
 HLIBGrantVerified bool `json:"hlib_grant_verified"`
 NativeAdmission bool `json:"native_admission"`
 AutonomousRetry bool `json:"autonomous_retry"`
 ProductionReady bool `json:"production_ready"`
}
func validID(s string)bool{
 if len(s)<1||len(s)>50{return false}
 for _,r:=range s{
  if !(r>='a'&&r<='z')&&!(r>='0'&&r<='9')&&r!='-'&&r!='_'{return false}
 }
 return true
}
func hex64(s string)bool{
 if len(s)!=64{return false}
 for _,c:=range s{if !((c>='0'&&c<='9')||(c>='a'&&c<='f')){return false}}
 return true
}
func regularAbsolute(path string)([]byte,error){
 if !filepath.IsAbs(path){return nil,refused}
 st,err:=os.Lstat(path)
 if err!=nil||!st.Mode().IsRegular()||st.Mode()&os.ModeSymlink!=0||st.Size()<1||st.Size()>maxDecision{return nil,refused}
 return os.ReadFile(path)
}
func readCanonical(path string,v any)([]byte,error){
 raw,err:=regularAbsolute(path);if err!=nil{return nil,refused}
 dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
 if err=dec.Decode(v);err!=nil{return nil,refused}
 var trailing any
 if dec.Decode(&trailing)!=io.EOF{return nil,refused}
 canonical,err:=json.Marshal(v)
 if err!=nil||!bytes.Equal(raw,canonical){return nil,refused}
 return raw,nil
}
func sha(raw []byte)string{
 digest:=sha256.Sum256(raw);return hex.EncodeToString(digest[:])
}
func validateSignedDecision(decisionPath,signaturePath,keyPath,retirementPath,manifestPath,prior string,attempt,epoch uint64)(decision,retirement,string,error){
 var d decision
 var witness retirement
 raw,err:=readCanonical(decisionPath,&d);if err!=nil{return d,witness,"",refused}
 keyData,err:=regularAbsolute(keyPath);if err!=nil{return d,witness,"",refused}
 sigData,err:=regularAbsolute(signaturePath);if err!=nil{return d,witness,"",refused}
 key,err:=hex.DecodeString(strings.TrimSpace(string(keyData)))
 if err!=nil||len(key)!=ed25519.PublicKeySize{return d,witness,"",refused}
 sig,err:=hex.DecodeString(strings.TrimSpace(string(sigData)))
 if err!=nil||len(sig)!=ed25519.SignatureSize||!ed25519.Verify(key,raw,sig){
  return d,witness,"",refused
 }
 if d.Schema!=schema||d.Classification!="HOSTED_GENERATED_ONLY"||
    d.Action!="NEW_REQUEST_NOT_REQUEUE"||!validID(d.PriorRequest)||
    d.PriorRequest!=prior||d.PriorAttempt!=attempt||attempt<1||
    d.Epoch!=epoch||epoch<1||d.SuccessorRequest!=fmt.Sprintf("%s-r%d",prior,attempt)||
    !validID(d.SuccessorRequest)||!hex64(d.ManifestSHA256)||!hex64(d.RetirementSHA256)||
    d.ExpiresUnix<=time.Now().Unix()||d.ExpiresUnix>time.Now().Unix()+300{
  return d,witness,"",refused
 }
 man,err:=regularAbsolute(manifestPath)
 if err!=nil||sha(man)!=d.ManifestSHA256{return d,witness,"",refused}
 seen,err:=readCanonical(retirementPath,&witness)
 if err!=nil||sha(seen)!=d.RetirementSHA256||
    witness.Schema!="btse-r68-owned-retirement/v1"||
    witness.Classification!="HOSTED_GENERATED_ONLY"||
    !witness.ChildSIGKILL||!witness.StageAbsent||
    witness.PiecesObserved<1||witness.TotalPieces<2||
    witness.PiecesObserved>=witness.TotalPieces{return d,witness,"",refused}
 return d,witness,sha(raw),nil
}
func controlledChild(binary,op,stateDir,manifestPath,stage,request string,epoch uint64)(priorStatus,error){
 var s priorStatus
 if !filepath.IsAbs(binary)||filepath.Base(binary)!="btse-r66-control"||!filepath.IsAbs(stateDir){return s,refused}
 st,e:=os.Lstat(binary);if e!=nil||!st.Mode().IsRegular()||st.Mode()&os.ModeSymlink!=0{return s,refused}
 cmd:=exec.Command(binary,"--op",op,"--state-dir",stateDir,
  "--manifest",manifestPath,"--stage",stage,
  "--request",request,"--epoch",fmt.Sprint(epoch))
 out,err:=cmd.Output()
 if err!=nil||len(out)>4096{return s,refused}
 dec:=json.NewDecoder(bytes.NewReader(out));dec.DisallowUnknownFields()
 if err:=dec.Decode(&s);err!=nil{return s,refused}
 // Existing R66 JSON has other documented metadata fields, so decode just
 // those fields into a separate limited shape below rather than allow unknown
 // fields at the child trust boundary (see explicit wrapper contract).
 return s,nil
}
func subprocess(binary,op,stateDir,manifestPath,stage,request string,epoch uint64)(priorStatus,error){
 var s priorStatus
 if !filepath.IsAbs(binary)||filepath.Base(binary)!="btse-r66-control"||!filepath.IsAbs(stateDir){return s,refused}
 st,e:=os.Lstat(binary);if e!=nil||!st.Mode().IsRegular()||st.Mode()&os.ModeSymlink!=0{return s,refused}
 cmd:=exec.Command(binary,"--op",op,"--state-dir",stateDir,
  "--manifest",manifestPath,"--stage",stage,
  "--request",request,"--epoch",fmt.Sprint(epoch))
 out,err:=cmd.Output()
 if err!=nil||len(out)>4096{return s,refused}
 var doc struct{
  State string `json:"state"`
  Attempt uint64 `json:"attempt"`
  SyntheticOnly bool `json:"synthetic_only"`
  AuthorityAdmitted bool `json:"authority_admitted"`
  NativeExecuted bool `json:"native_executed"`
  AutoRetryAuthorized bool `json:"auto_retry_authorized"`
  Classification string `json:"classification"`
  Operation string `json:"operation"`
 }
 if json.Unmarshal(out,&doc)!=nil||doc.Operation!=op||
    doc.Classification!="HOSTED_SYNTHETIC_TASK_JOURNAL_NOT_NATIVE"||
    !doc.SyntheticOnly||doc.AuthorityAdmitted||doc.NativeExecuted||doc.AutoRetryAuthorized{return s,refused}
 return priorStatus{State:doc.State,Attempt:doc.Attempt,
  SyntheticOnly:doc.SyntheticOnly,AuthorityAdmitted:doc.AuthorityAdmitted,
  NativeExecuted:doc.NativeExecuted,AutoRetryAuthorized:doc.AutoRetryAuthorized},nil
}
func run(binary,stateDir,manifestPath,stage,prior,decisionPath,sigPath,keyPath,retirePath string,attempt,epoch uint64)(output,error){
 var r output
 if os.Getenv("BTSE_R68_SYNTHETIC_RECOVERY")!="1"||
    os.Getenv("BTSE_R66_GENERATED_ONLY")!="1"||
    !filepath.IsAbs(stage)||!filepath.IsAbs(stateDir){return r,refused}
 d,_,dhash,err:=validateSignedDecision(decisionPath,sigPath,keyPath,retirePath,manifestPath,prior,attempt,epoch)
 if err!=nil{return r,refused}
 if _,err=os.Lstat(stage);!os.IsNotExist(err){return r,refused}
 // Do not infer native cleanup; only reject a residual owned synthetic stage.
 // Reconcile and check the old R26 durable record *before* admitting any
 // successor. The old UNKNOWN record remains a durable tombstone.
 previous,err:=subprocess(binary,"status",stateDir,manifestPath,stage,prior,epoch)
 if err!=nil||previous.State!="UNKNOWN"||previous.Attempt!=attempt{return r,refused}
 next,err:=subprocess(binary,"prepare",stateDir,manifestPath,stage,d.SuccessorRequest,epoch)
 if err!=nil||next.State!="QUEUED"||next.Attempt!=0{return r,refused}
 return output{Schema:"btse-r68-hosted-successor-receipt/v1",
  Classification:"SIGNED_GENERATED_FIXTURE_NEW_TASK_NOT_NATIVE",
  PriorState:previous.State,PriorAttempt:previous.Attempt,
  SuccessorState:next.State,SuccessorRequest:d.SuccessorRequest,
  DecisionSHA256:dhash,RetirementSHA256:d.RetirementSHA256,
  SuccessorClaimed:false,HLIBGrantVerified:false,NativeAdmission:false,
  AutonomousRetry:false,ProductionReady:false},nil
}
func main(){
 binary:=flag.String("control","","Absolute R66 Go journal CLI")
 dir:=flag.String("state-dir","","Preexisting disposable state root")
 manifest:=flag.String("manifest","","Exact generated-only manifest")
 stage:=flag.String("prior-stage","","Owned prior-stage path; MUST be absent")
 prior:=flag.String("prior-request","","Exact prior R26 request ID")
 attempt:=flag.Uint64("prior-attempt",1,"Exact UNKNOWN attempt ID")
 epoch:=flag.Uint64("epoch",1,"Synthetic fixture epoch")
 dec:=flag.String("decision","","Canonical signed fixture decision JSON")
 sig:=flag.String("signature","","Detached Ed25519 signature (hex)")
 key:=flag.String("public-key","","Fixture public verification key (hex)")
 retire:=flag.String("retirement","","Canonical fixture retirement observation JSON")
 flag.Parse()
 report,err:=run(*binary,*dir,*manifest,*stage,*prior,*dec,*sig,*key,*retire,*attempt,*epoch)
 if err!=nil{fmt.Fprintln(os.Stderr,"R68_UNAUTHORIZED_OR_AMBIGUOUS");os.Exit(2)}
 if json.NewEncoder(os.Stdout).Encode(report)!=nil{fmt.Fprintln(os.Stderr,"R68_OUTPUT_REFUSED");os.Exit(2)}
}
