package task
import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "net/http"
 "net/http/httptest"
 "os"
 "os/exec"
 "strings"
 "testing"
 "time"
 client "../../r38/client"
)
func r38Request(op,token string,body any)[]byte{
 data,_:=json.Marshal(map[string]any{"Operation":op,"Token":token,"Body":body})
 return data
}
func r38Call(t *testing.T,server,op,token string,body any)(int,map[string]any){
 t.Helper()
 var output bytes.Buffer
 status,err:=client.Execute(context.Background(),server,bytes.NewReader(r38Request(op,token,body)),&output)
 if err!=nil{t.Fatalf("generated client transport refused: status=%d err=%v",status,err)}
 var decoded map[string]any
 if err=json.Unmarshal(output.Bytes(),&decoded);err!=nil{t.Fatal(err)}
 return status,decoded
}
func TestR38ActualCLISubprocessAndSharedHTTPJournal(t *testing.T){
 p,raw,nfo:=fixturePlan()
 fence,_:=r32Fixture(p)
 store,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)}
 api:=&TaskAPI{Engine:&PieceTask{Store:store,Admit:fence},Auth:fence}
 server:=httptest.NewServer(api.Handler());defer server.Close()
 spec:=specForPiece(p,16384,"r38-external-cli")
 req:=r38Request("prepare",r32Token,taskEnvelope{Spec:spec,Plan:p})
 ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,"go","run","../../r38/cmd","-server",server.URL)
 cmd.Stdin=bytes.NewReader(req)
 cmd.Env=append(os.Environ(),"GO111MODULE=off","GOPROXY=off","GOSUMDB=off")
 rawResult,err:=cmd.CombinedOutput()
 if err!=nil{t.Fatalf("real compiled CLI refused local fixture: %v %s",err,string(rawResult))}
 var prepared map[string]any
 if err=json.Unmarshal(rawResult,&prepared);err!=nil{t.Fatal(err)}
 if prepared["state"]!="QUEUED"||prepared["http_status"]!=float64(200){
  t.Fatalf("no queued state: %+v",prepared)
 }
 if bytes.Contains(rawResult,[]byte(r32Token)){t.Fatal("CLI echoed bearer credential")}
 status,queued:=r38Call(t,server.URL,"status",r32Token,taskStatus{Spec:spec})
 if status!=200||queued["state"]!="QUEUED"{t.Fatalf("prepared status mismatched %d %+v",status,queued)}
 resource:=&measuredReader{data:raw}
 delivered,receipt,err:=api.Engine.Acquire(context.Background(),spec,p,resource)
 if err!=nil||len(delivered)!=len(nfo)||receipt.VerifiedPieceBytes!=8089||resource.calls!=1{
  t.Fatalf("injected fixture worker failed %+v %v",receipt,err)
 }
 status,verified:=r38Call(t,server.URL,"status",r32Token,taskStatus{Spec:spec})
 if status!=200||verified["state"]!="VERIFIED"||
  verified["verified_piece_bytes"]!=float64(8089)||
  verified["range_digest"]!=receipt.FileSHA256{
  t.Fatalf("CLI/API verified readback differs %+v",verified)
 }
 replay,again:=r38Call(t,server.URL,"prepare",r32Token,taskEnvelope{Spec:spec,Plan:p})
 if replay!=200||again["state"]!="VERIFIED"||resource.calls!=1{t.Fatal("replay started new task")}
 cancelSpec:=spec;cancelSpec.RequestID="r38-cancel"
 status,_=r38Call(t,server.URL,"prepare",r32Token,taskEnvelope{Spec:cancelSpec,Plan:p})
 if status!=200{t.Fatal("cancel fixture was not prepared")}
 status,cancelResult:=r38Call(t,server.URL,"cancel",r32Token,taskStatus{Spec:cancelSpec})
 if status!=200||cancelResult["state"]!="CANCELLED"{t.Fatal("cancel not propagated")}
 t.Log("R38_CLIENT actual_go_cli_process=true HTTPS_not_qualified=true loopback_only=true prepare_status_cancel_parity=true replay_zero_second_transfer=true")
}
func TestR38NegativeScopesAndCredentialCustody(t *testing.T){
 p,_,_:=fixturePlan();fence,_:=r32Fixture(p)
 st,_:=Open(t.TempDir());server:=httptest.NewServer((&TaskAPI{
  Engine:&PieceTask{Store:st,Admit:fence},Auth:fence,
 }).Handler());defer server.Close()
 spec:=specForPiece(p,16384,"r38-negative")
 for _,scenario:=range []struct{name,op,token string;spec Spec;status int}{
  {"wrong-token","prepare","invalid-fixture-token",spec,401},
  {"wrong-subject","prepare",r32Token,func()Spec{s:=spec;s.Scope.Subject="another";return s}(),403},
  {"wrong-epoch","prepare",r32Token,func()Spec{s:=spec;s.Scope.Epoch=2;return s}(),403},
 }{
  body:=taskEnvelope{Spec:scenario.spec,Plan:p}
  status,reply:=r38Call(t,server.URL,scenario.op,scenario.token,body)
  if status!=scenario.status||reply["error"]==nil{
   t.Fatalf("%s denied incorrectly: %d %+v",scenario.name,status,reply)
  }
  out,_:=json.Marshal(reply)
  if bytes.Contains(out,[]byte(r32Token)){t.Fatal("response echoed sensitive bearer")}
 }
 for _,bad:=range []string{"http://example.com:443","https://127.0.0.1:443","http://127.0.0.1:3333/unreviewed","http://localhost:3333"}{
  if _,err:=client.ServerRoute(bad);!errors.Is(err,client.ErrRefused){t.Fatalf("nonfixture destination accepted: %s",bad)}
 }
 var out bytes.Buffer
 if _,err:=client.Execute(context.Background(),server.URL,
  strings.NewReader(`{"Operation":"acquire","Token":"generated-credential","Body":{}}`),&out);!errors.Is(err,client.ErrRefused){
  t.Fatal("client exposed an acquisition route")
 }
 if out.Len()!=0{t.Fatal("client echoed failed credential")}
 t.Log("R38_REFUSAL wrong_subject_epoch_token=true external_hosts_denied=true acquire_not_supported=true no_token_echo=true")
}
func TestR38RejectsRedirectAndUntrustedFields(t *testing.T){
 reached:=false
 destination:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){reached=true;w.WriteHeader(200)}))
 defer destination.Close()
 redirect:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  http.Redirect(w,r,destination.URL+"/v1/tasks/status",http.StatusTemporaryRedirect)
 }))
 defer redirect.Close()
 req:=r38Request("status","generated-credential",map[string]string{"Spec":"fixture"})
 var out bytes.Buffer
 _,err:=client.Execute(context.Background(),redirect.URL,bytes.NewReader(req),&out)
 if !errors.Is(err,client.ErrRefused)||reached||out.Len()!=0{t.Fatal("redirect followed or response leaked")}
 tainted:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Content-Type","application/json")
  _,_=w.Write([]byte(`{"state":"VERIFIED","request_id":"r38","Bearer":"should-never-project"}`))
 }))
 defer tainted.Close()
 _,err=client.Execute(context.Background(),tainted.URL,bytes.NewReader(req),&out)
 if !errors.Is(err,client.ErrRefused)||out.Len()!=0{t.Fatal("unreviewed response field surfaced")}
 t.Log("R38_REDIRECT cross_host_followed=false response_unknown_field_refused=true")
}
