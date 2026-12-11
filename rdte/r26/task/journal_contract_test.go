//go:build linux
package task
import(
 "context"
 "errors"
 "net/http"
 "os"
 "testing"
)
func TestR33OneLockedJournalServesHTTPAndVerifiedWorker(t *testing.T){
 dir:=t.TempDir();if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 owner,err:=OpenExclusiveWorker(dir);if err!=nil{t.Fatal(err)}
 defer owner.Close()
 p,raw,desc:=fixturePlan()
 auth:=fixtureIdentity{expected:Caller{Subject:p.Scope.Subject,Target:p.Scope.Target,
  Manifest:p.Scope.Manifest,Access:p.Scope.Access,Grant:p.Scope.Grant,Epoch:p.Scope.Epoch}}
 api,err:=NewLockedTaskAPI(owner,auth,&fixtureAdmission{expected:p.Scope})
 if err!=nil{t.Fatal(err)}
 spec:=specForPiece(p,16384,"r33-owned-task")
 request:=postAPI(api.Handler(),"/v1/tasks/prepare",taskEnvelope{Spec:spec,Plan:p},
   "fixture-token-issuer-01",nil)
 if request.Code!=200{t.Fatalf("locked prepare refused %d %s",request.Code,request.Body.String())}
 if err:=R31child(dir,"probe").Run();err==nil{t.Fatal("second process admitted while API owned journal")
 }else if e,ok:=err.(*os.PathError);ok{t.Fatal("probe invocation failed",e)}else if exit,ok:=err.(interface{ExitCode()int});!ok||exit.ExitCode()!=31{
  t.Fatalf("unrecognized second-process exit %v",err)
 }
 reader:=&measuredReader{data:raw}
 bytes,receipt,err:=api.Engine.Acquire(context.Background(),spec,p,reader)
 if err!=nil||len(bytes)!=len(desc)||receipt.VerifiedPieceBytes!=8089||reader.calls!=1{
  t.Fatalf("Go worker did not commit within exclusive journal %+v %v",receipt,err)
 }
 status:=postAPI(api.Handler(),"/v1/tasks/status",taskStatus{Spec:spec},
   "fixture-token-issuer-01",nil)
 if status.Code!=http.StatusOK{t.Fatalf("HTTP readback missing %d",status.Code)}
 if err:=owner.Close();err!=nil{t.Fatal(err)}
 if stale:=postAPI(api.Handler(),"/v1/tasks/status",taskStatus{Spec:spec},
   "fixture-token-issuer-01",nil);stale.Code==200{t.Fatal("closed-owner API still served old state")}
 reopened,err:=OpenExclusiveWorker(dir);if err!=nil{t.Fatal(err)}
 defer reopened.Close()
 durable,err:=reopened.Status(spec)
 if err!=nil||durable.State!="VERIFIED"||durable.ChargedBytes!=8089{
  t.Fatalf("reopened owner missing durable state %+v %v",durable,err)
 }
 t.Log("R33_LOCKED_API one_owned_journal=true HTTP_prepare_status=true Go_piece_verified=true subprocess_double_owner_denied=true reopen_verified=true")
}
func TestR33NoUnlockedRuntimeFallback(t *testing.T){
 p,_,_:=fixturePlan()
 auth:=fixtureIdentity{expected:Caller{Subject:p.Scope.Subject,Target:p.Scope.Target,
  Manifest:p.Scope.Manifest,Access:p.Scope.Access,Grant:p.Scope.Grant,Epoch:p.Scope.Epoch}}
 if _,err:=NewLockedTaskAPI(nil,auth,&fixtureAdmission{expected:p.Scope});!errors.Is(err,ErrWorkerClosed){
  t.Fatal("nil kernel worker accepted",err)
 }
 dir:=t.TempDir();if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 owner,err:=OpenExclusiveWorker(dir);if err!=nil{t.Fatal(err)}
 defer owner.Close()
 if _,err:=NewLockedTaskAPI(owner,nil,&fixtureAdmission{expected:p.Scope});!errors.Is(err,ErrWorkerClosed){
  t.Fatal("nil external authenticator accepted",err)
 }
 if _,err:=NewLockedTaskAPI(owner,auth,nil);!errors.Is(err,ErrWorkerClosed){
  t.Fatal("nil external admission accepted",err)
 }
 t.Log("R33_CONSTRUCTOR no_unlocked_journal_no_authenticator_no_admission=true")
}
