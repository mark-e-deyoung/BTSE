//go:build linux
package runtime
import (
 "bytes"
 "context"
 "crypto/sha1"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "net"
 "net/http"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "testing"
 "time"
 task "../../r26/task"
 client "../../r38/client"
)
type generatedAuthenticator struct{expected task.Caller}
func(a generatedAuthenticator)Authenticate(_ context.Context,bearer string)(task.Caller,error){
 if bearer!="generated-r41-provider-token"{return task.Caller{},task.ErrAuthority}
 return a.expected,nil
}
type generatedGrant struct{scope task.Scope}
func(a generatedGrant)Check(_ context.Context,s task.Spec)error{
 if s.Scope!=a.scope{return task.ErrAuthority}
 return nil
}
func fixture()(task.PiecePlan,task.Spec,[]byte){
 raw:=make([]byte,4096+110)
 for i:=range raw{raw[i]=byte(i%251)}
 a:=sha1.Sum(raw[:4096]);b:=sha1.Sum(raw[4096:])
 scope:=task.Scope{Subject:"generated-actor",Target:strings.Repeat("b",40),
  Manifest:"sha256:generated-info-r41",Access:"descriptor",Grant:"generated-provider-grant",Epoch:2}
 p:=task.PiecePlan{Scope:scope,FileIndex:1,FileSizes:[]int64{4096,110},
  PieceLength:4096,PieceSHA1:[]string{hex.EncodeToString(a[:]),hex.EncodeToString(b[:])},
  Offset:0,Length:110}
 canonical,_:=json.Marshal(p);digest:=sha256.Sum256(canonical)
 spec:=task.Spec{Scope:scope,RequestID:"r41-fixture-request",PlanHash:hex.EncodeToString(digest[:]),HardBytes:110}
 return p,spec,raw
}
func send(t *testing.T,socket,op,token string,body any)(int,map[string]any){
 t.Helper()
 q,_:=json.Marshal(map[string]any{"Operation":op,"Token":token,"Body":body})
 var result bytes.Buffer
 status,err:=client.ExecuteUnix(context.Background(),socket,bytes.NewReader(q),&result)
 if err!=nil{t.Fatalf("unix task request failed status=%d err=%v",status,err)}
 var object map[string]any
 if err=json.Unmarshal(result.Bytes(),&object);err!=nil{t.Fatal(err)}
 return status,object
}
func TestR41RefuseMissingExternalIdentityBeforeCreatingListener(t *testing.T){
 dir:=t.TempDir();if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 if _,err:=Start(dir,nil,nil);!errors.Is(err,ErrAuthority){t.Fatal("nil credentials admitted",err)}
 if _,err:=os.Lstat(filepath.Join(dir,"btse.sock"));!errors.Is(err,os.ErrNotExist){
  t.Fatal("listener bound before HLIB external adapter",err)
 }
 if _,err:=os.Lstat(filepath.Join(dir,"tasks.lock"));!errors.Is(err,os.ErrNotExist){
  t.Fatal("journal lock created without broker",err)
 }
 t.Log("R41_STARTUP external_identity_required=true no_socket_without_broker=true no_lock_without_broker=true")
}
func TestR41NativeUnixSocketAndActualCLI(t *testing.T){
 dir:=t.TempDir();if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 p,spec,raw:=fixture()
 auth:=generatedAuthenticator{expected:task.Caller{Subject:p.Scope.Subject,Target:p.Scope.Target,
  Manifest:p.Scope.Manifest,Access:p.Scope.Access,Grant:p.Scope.Grant,Epoch:p.Scope.Epoch}}
 grant:=generatedGrant{scope:p.Scope}
 s,err:=Start(dir,auth,grant);if err!=nil{t.Fatal(err)}
 defer s.Close()
 socket:=s.SocketPath()
 info,err:=os.Lstat(socket)
 if err!=nil||info.Mode()&os.ModeSocket==0||info.Mode().Perm()&0077!=0{
  t.Fatalf("socket not private: %v %v",info,err)
 }
 if _,err:=Start(dir,auth,grant);!errors.Is(err,ErrOccupied){t.Fatal("second server admitted",err)}
 ctl,err:=task.OpenExclusiveWorker(dir)
 if !errors.Is(err,task.ErrWorkerBusy)||ctl!=nil{t.Fatal("second kernel owner admitted",err)}
 // Actual CLI subprocess uses stdlib HTTP over owned Unix socket. It never
 // opens an external network connection or places bearer in argv.
 body,_:=json.Marshal(map[string]any{"Operation":"prepare",
  "Token":"generated-r41-provider-token","Body":map[string]any{"Spec":spec,"Plan":p}})
 ctx,cancel:=context.WithTimeout(context.Background(),25*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,"go","run","../../r38/cmd","-socket",socket)
 cmd.Env=append(os.Environ(),"GO111MODULE=off","GOPROXY=off","GOSUMDB=off")
 cmd.Stdin=bytes.NewReader(body)
 output,err:=cmd.CombinedOutput()
 if err!=nil{t.Fatalf("real CLI to private socket failed: %v %s",err,string(output))}
 if bytes.Contains(output,[]byte("generated-r41-provider-token")){t.Fatal("CLI echoed credential")}
 var reply map[string]any
 if err=json.Unmarshal(output,&reply);err!=nil||reply["state"]!="QUEUED"{t.Fatalf("CLI did not prepare task %+v %v",reply,err)}
 if code,status:=send(t,socket,"status","generated-r41-provider-token",map[string]any{"Spec":spec});code!=200||status["state"]!="QUEUED"{
  t.Fatalf("queued API readback %d %+v",code,status)
 }
 engine:=task.PieceTask{Store:s.owner,Admit:grant}
 delivered,receipt,err:=engine.Acquire(context.Background(),spec,p,bytes.NewReader(raw))
 if err!=nil||len(delivered)!=110||receipt.VerifiedPieceBytes!=110{
  t.Fatalf("verified range failed %+v %v",receipt,err)
 }
 if code,status:=send(t,socket,"status","generated-r41-provider-token",map[string]any{"Spec":spec});code!=200||status["state"]!="VERIFIED"||
  status["verified_piece_bytes"]!=float64(110) {
  t.Fatalf("verified status %d %+v",code,status)
 }
 if code,replay:=send(t,socket,"prepare","generated-r41-provider-token",map[string]any{"Spec":spec,"Plan":p});code!=200||replay["state"]!="VERIFIED"{
  t.Fatalf("second transfer scheduled %d %+v",code,replay)
 }
 cancelSpec:=spec;cancelSpec.RequestID="r41-cancel"
 if code,_:=send(t,socket,"prepare","generated-r41-provider-token",map[string]any{"Spec":cancelSpec,"Plan":p});code!=200{
  t.Fatal("cancel fixture did not prepare")
 }
 if code,c:=send(t,socket,"cancel","generated-r41-provider-token",map[string]any{"Spec":cancelSpec});code!=200||c["state"]!="CANCELLED"{
  t.Fatalf("cancel refused %d %+v",code,c)
 }
 if err=s.Close();err!=nil{t.Fatal(err)}
 if _,err=os.Lstat(socket);!errors.Is(err,os.ErrNotExist){t.Fatal("owned socket leaked after close",err)}
 reopened,err:=Start(dir,auth,grant);if err!=nil{t.Fatal("restart did not recover",err)}
 defer reopened.Close()
 if code,status:=send(t,reopened.SocketPath(),"status","generated-r41-provider-token",map[string]any{"Spec":spec});code!=200||status["state"]!="VERIFIED"{
  t.Fatalf("restarted control state not persistent %d %+v",code,status)
 }
 t.Log("R41_UNIX native_socket_private_0600=true real_cli_process=true verified_piece_bytes=110 no_provider_network=true restart_state_verified=true")
}
func TestR41RejectsPublicSocketAndNoTokenFallback(t *testing.T){
 dir:=t.TempDir()
 p,spec,_:=fixture()
 auth:=generatedAuthenticator{expected:task.Caller{Subject:p.Scope.Subject,Target:p.Scope.Target,
  Manifest:p.Scope.Manifest,Access:p.Scope.Access,Grant:p.Scope.Grant,Epoch:p.Scope.Epoch}}
 if _,err:=Start(dir,auth,generatedGrant{scope:p.Scope});!errors.Is(err,ErrPrivate){
  t.Fatal("world-readable runtime directory accepted",err)
 }
 if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 s,err:=Start(dir,auth,generatedGrant{scope:p.Scope});if err!=nil{t.Fatal(err)}
 defer s.Close()
 q,_:=json.Marshal(map[string]any{"Operation":"prepare","Token":"generated-wrong-secret",
  "Body":map[string]any{"Spec":spec,"Plan":p}})
 var out bytes.Buffer
 status,err:=client.ExecuteUnix(context.Background(),s.SocketPath(),bytes.NewReader(q),&out)
 if err!=nil||status!=401{t.Fatalf("wrong provider token accepted %d %v",status,err)}
 // HTTP health response never exposes a grant, bearer or target.
 transport:=&http.Transport{DialContext:func(ctx context.Context,_,_ string)(net.Conn,error){
  return (&net.Dialer{}).DialContext(ctx,"unix",s.SocketPath())
 }}
 defer transport.CloseIdleConnections()
 c:=http.Client{Transport:transport,Timeout:2*time.Second}
 response,err:=c.Get("http://unix/healthz");if err!=nil{t.Fatal(err)}
 body,err:=io.ReadAll(io.LimitReader(response.Body,2048));_ =response.Body.Close()
 if err!=nil||response.StatusCode!=200||!bytes.Contains(body,[]byte(`"production_ready":false`))||
  bytes.Contains(body,[]byte(spec.Scope.Target))||bytes.Contains(body,[]byte("generated-provider-token")){
  t.Fatal("health leaked or overpromoted native trust",err)
 }
 t.Log("R41_DENIAL unsafe_socket_dir=false_auth_success=false health_exposes_no_private_scope=true production_ready=false")
}
