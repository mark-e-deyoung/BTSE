//go:build linux
package task
import(
 "context"
 "errors"
 "net/http"
 "os"
 "testing"
)
func TestR34LockedHTTPBrokerAndVerifiedWorker(t *testing.T){
 dir:=t.TempDir();if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 owner,err:=OpenExclusiveWorker(dir);if err!=nil{t.Fatal(err)}
 defer owner.Close()
 p,raw,desc:=fixturePlan()
 fence,source:=r32Fixture(p)
 api,err:=NewLockedTaskAPI(owner,fence,fence)
 if err!=nil{t.Fatal(err)}
 spec:=specForPiece(p,16384,"r34-native-shape")
 prepared:=postAPI(api.Handler(),"/v1/tasks/prepare",taskEnvelope{Spec:spec,Plan:p},r32Token,nil)
 if prepared.Code!=200{t.Fatalf("fresh locked prepare %d %s",prepared.Code,prepared.Body.String())}
 if err:=R31child(dir,"probe").Run();err==nil{t.Fatal("second process admitted")}
 reader:=&measuredReader{data:raw}
 bytes,receipt,err:=api.Engine.Acquire(context.Background(),spec,p,reader)
 if err!=nil||len(bytes)!=len(desc)||receipt.VerifiedPieceBytes!=8089||reader.calls!=1{
  t.Fatalf("locked source verified piece failed %+v %v",receipt,err)
 }
 if n:=source.grantCount();n<3{t.Fatalf("broker grant not rechecked before and after effect: %d",n)}
 read:=postAPI(api.Handler(),"/v1/tasks/status",taskStatus{Spec:spec},r32Token,nil)
 if read.Code!=http.StatusOK{t.Fatal("fresh verified readback denied",read.Code)}
 source.changeGrant(func(g *GrantProjection){g.GrantState="REVOKED";g.ResourceRevision="rev-2"})
 denied:=postAPI(api.Handler(),"/v1/tasks/status",taskStatus{Spec:spec},r32Token,nil)
 if denied.Code!=403{t.Fatalf("revoked credential/grant exposed receipt %d",denied.Code)}
 if err:=owner.Close();err!=nil{t.Fatal(err)}
 reopened,err:=OpenExclusiveWorker(dir);if err!=nil{t.Fatal(err)}
 defer reopened.Close()
 durable,err:=reopened.Status(spec)
 if err!=nil||durable.State!="VERIFIED"{t.Fatalf("durable journal lost after close %+v %v",durable,err)}
 t.Log("R34_COMPOSE locked_single_writer=true external_fresh_auth=true HTTP_API=true verified_piece=true post_revocation_HTTP_denied=true")
}
func TestR34RevocationDuringLockedPieceReadLeavesUnknown(t *testing.T){
 dir:=t.TempDir();if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 owner,err:=OpenExclusiveWorker(dir);if err!=nil{t.Fatal(err)}
 defer owner.Close()
 p,raw,_:=fixturePlan();fence,src:=r32Fixture(p)
 engine:=PieceTask{Store:owner,Admit:fence}
 spec:=specForPiece(p,16384,"r34-revoked")
 if _,err:=engine.Prepare(context.Background(),spec,p);err!=nil{t.Fatal(err)}
 reader:=&measuredReader{data:raw,hook:func(){
  src.changeGrant(func(g *GrantProjection){g.GrantState="REVOKED"})
 }}
 returned,_,err:=engine.Acquire(context.Background(),spec,p,reader)
 if !errors.Is(err,ErrAuthority)||len(returned)!=0{t.Fatal("broker-revoked piece returned data",err)}
 if err:=owner.RecoverExclusive();err!=nil{t.Fatal(err)}
 state,err:=owner.Status(spec)
 if err!=nil||state.State!="UNKNOWN"{t.Fatalf("mid-effect outcome not marked UNKNOWN %+v %v",state,err)}
 if _,_,err:=engine.Acquire(context.Background(),spec,p,&measuredReader{data:raw});!errors.Is(err,ErrAuthority){
  t.Fatal("auto retried revoked task",err)
 }
 t.Log("R34_MID_EFFECT fresh_provider_denial=true zero_returned_bytes=true locked_UNKNOWN=true automatic_replay=0")
}
func TestR34MissingBrokerRejectsLockedTask(t *testing.T){
 dir:=t.TempDir();if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 owner,err:=OpenExclusiveWorker(dir);if err!=nil{t.Fatal(err)}
 defer owner.Close()
 p,_,_:=fixturePlan();fence,src:=r32Fixture(p)
 fence.TrustedIssuer=""
 api,err:=NewLockedTaskAPI(owner,fence,fence)
 if err!=nil{t.Fatal(err)}
 spec:=specForPiece(p,16384,"r34-no-issuer")
 if out:=postAPI(api.Handler(),"/v1/tasks/prepare",taskEnvelope{Spec:spec,Plan:p},r32Token,nil);out.Code!=401{
  t.Fatalf("missing issuer accepted %d",out.Code)
 }
 fence.TrustedIssuer=r32Issuer
 src.mu.Lock();src.failGrant=true;src.mu.Unlock()
 if out:=postAPI(api.Handler(),"/v1/tasks/prepare",taskEnvelope{Spec:spec,Plan:p},r32Token,nil);out.Code!=403{
  t.Fatalf("broker outage admitted task %d",out.Code)
 }
 t.Log("R34_FAILCLOSED absent_issuer_and_current_broker_denied=true")
}
