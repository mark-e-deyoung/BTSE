package selection
import (
 "bytes"
 "context"
 "encoding/json"
 "os"
 "os/exec"
 "strings"
 "testing"
 "time"
)
func runPreviewCLI(t *testing.T,raw []byte)(int,[]byte,[]byte){
 t.Helper()
 ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,"go","run","../cmd")
 cmd.Env=append(os.Environ(),"GO111MODULE=off","GOPROXY=off","GOSUMDB=off")
 cmd.Stdin=bytes.NewReader(raw)
 var stdout,stderr bytes.Buffer;cmd.Stdout=&stdout;cmd.Stderr=&stderr
 err:=cmd.Run()
 if err==nil{return 0,stdout.Bytes(),stderr.Bytes()}
 exit,ok:=err.(*exec.ExitError)
 if !ok{t.Fatalf("R43 CLI invocation failed: %v",err)}
 return exit.ExitCode(),stdout.Bytes(),stderr.Bytes()
}
func TestR43ActualSubprocessNoAcquisitionAndRepeatableCost(t *testing.T){
 q:=fixture()
 q.BudgetBytes=3099
 body,err:=json.Marshal(q);if err!=nil{t.Fatal(err)}
 code,out,diagnostic:=runPreviewCLI(t,body)
 if code!=0{t.Fatalf("R43 CLI returned %d %s",code,diagnostic)}
 var response struct {
  Schema string
  Result Response
 }
 if err=json.Unmarshal(out,&response);err!=nil{t.Fatal(err)}
 if response.Schema!="btse-advisory-union-v0"||
  response.Result.Authorization!="NONE_ADVISORY_ONLY"||
  response.Result.MetadataTrust!="CALLER_SUPPLIED_MANIFEST_UNVERIFIED"||
  response.Result.ChargedBytes!=3099||
  response.Result.PayloadBytesRequested!=0||response.Result.ImplicitAcquisition{
  t.Fatalf("untrusted/admitted preview leakage: %+v",response)
 }
 if bytes.Contains(out,[]byte("generated-grant-"))||bytes.Contains(out,[]byte("generated-owner")){
  t.Fatal("scope subject or grant leaked in advisory output")
 }
 repeat,again,_:=runPreviewCLI(t,body)
 if repeat!=0||!bytes.Equal(again,out){t.Fatal("advisory CLI nondeterministic")}
 t.Log("R43_OFFLINE_CLI compiled_go_subprocess=true targets=2 cost=3099 verified_metadata_claim=false acquisition=false idempotent=true")
}
func TestR43NegativePayloadAndMisleadingFlagsRefused(t *testing.T){
 valid,_:=json.Marshal(fixture())
 scenarios:=[]struct{name string;body []byte}{
  {"unknown-field",append(append([]byte(nil),valid[:len(valid)-1]...),[]byte(`, "UntrustedProviderToken":"bad"}`)... )},
  {"trailing-request",append(append([]byte(nil),valid...),[]byte(` {"Another":1}`)... )},
  {"oversized",[]byte(strings.Repeat("x",256*1024+1))},
  {"missing-candidates",[]byte(`{"Candidates":[],"BudgetBytes":0,"MaxVisits":1}`)},
 }
 for _,c:=range scenarios{
  code,out,_:=runPreviewCLI(t,c.body)
  if code==0||len(out)!=0{t.Errorf("%s unexpectedly returned advisory, status=%d output=%q",c.name,code,out)}
 }
 t.Log("R43_DENY invalid_json_unknown_field_trailing_bytes_no_candidates=true zero_output_on_refusal=true")
}
