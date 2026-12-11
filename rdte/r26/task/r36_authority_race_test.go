package task

// These fixtures deliberately revoke HLIB/provider authority BETWEEN operations
// on two different planes. No native HLIB protocol, provider or real peer is used.
import (
 "context"
 "errors"
 "net/http"
 "strings"
 "testing"
)
type r36RacingJournal struct {
 TaskJournal
 afterSubmit func()
 afterStatus func()
}
func (j *r36RacingJournal)Submit(s Spec)(Record,error){
 r,e:=j.TaskJournal.Submit(s)
 if e==nil && j.afterSubmit!=nil{j.afterSubmit()}
 return r,e
}
func (j *r36RacingJournal)Status(s Spec)(Record,error){
 r,e:=j.TaskJournal.Status(s)
 if e==nil && j.afterStatus!=nil{j.afterStatus()}
 return r,e
}
func TestR36RevokeBetweenJournalStatusAndHTTPResponse(t *testing.T){
 p,raw,_:=fixturePlan()
 fence,source:=r32Fixture(p)
 store,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)}
 spec:=specForPiece(p,16384,"r36-journal-read")
 engine:=&PieceTask{Store:store,Admit:fence}
 if _,err:=engine.Prepare(context.Background(),spec,p);err!=nil{t.Fatal(err)}
 if _,_,err:=engine.Acquire(context.Background(),spec,p,&measuredReader{data:raw});err!=nil{t.Fatal(err)}
 race:=&r36RacingJournal{TaskJournal:store,afterStatus:func(){
  source.changeGrant(func(g *GrantProjection){g.GrantState="REVOKED";g.ResourceRevision="rev-2"})
 }}
 engine.Store=race
 api:=&TaskAPI{Engine:engine,Auth:fence}
 out:=postAPI(api.Handler(),"/v1/tasks/status",taskStatus{Spec:spec},r32Token,nil)
 if out.Code!=http.StatusForbidden||!strings.Contains(out.Body.String(),"ADMISSION_CHANGED_DURING_READ"){
  t.Fatalf("journal status disclosed despite revoked broker: %d %s",out.Code,out.Body.String())
 }
 if strings.Contains(out.Body.String(), "range_digest")||strings.Contains(out.Body.String(),spec.RequestID){
  t.Fatal("stale verified status leaked through HTTP")
 }
 record,err:=store.Status(spec)
 if err!=nil||record.State!="VERIFIED"{t.Fatalf("underlying independent journal was not verified %+v %v",record,err)}
 t.Log("R36_READ_FENCE existing_verified_journal=true broker_revoked_midread=true response_denied=true digest_not_disclosed=true")
}
func TestR36RevokeAfterPersistBeforePrepareResponse(t *testing.T){
 p,raw,_:=fixturePlan();fence,source:=r32Fixture(p)
 store,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)}
 spec:=specForPiece(p,16384,"r36-submission")
 race:=&r36RacingJournal{TaskJournal:store,afterSubmit:func(){
  source.changeGrant(func(g *GrantProjection){g.GrantState="REVOKED";g.ResourceRevision="rev-3"})
 }}
 engine:=&PieceTask{Store:race,Admit:fence};api:=&TaskAPI{Engine:engine,Auth:fence}
 out:=postAPI(api.Handler(),"/v1/tasks/prepare",taskEnvelope{Spec:spec,Plan:p},r32Token,nil)
 if out.Code!=http.StatusForbidden||!strings.Contains(out.Body.String(),"ADMISSION_CHANGED_DURING_PREPARE"){
  t.Fatalf("revoked submit acknowledged as authorized: %d %s",out.Code,out.Body.String())
 }
 record,err:=store.Status(spec)
 if err!=nil||record.State!="QUEUED"{t.Fatalf("fixture expected durable pending state %+v %v",record,err)}
 reader:=&measuredReader{data:raw}
 bytes,_,err:=engine.Acquire(context.Background(),spec,p,reader)
 if !errors.Is(err,ErrAuthority)||len(bytes)!=0||reader.calls!=0{
  t.Fatalf("revoked pending task caused fetch: len=%d calls=%d err=%v",len(bytes),reader.calls,err)
 }
 t.Log("R36_PREPARE_FENCE queued_durable_but_revoked=true response_denied=true source_reads=0 no_automatic_replay=true")
}
func TestR36StillAllowsUnchangedAuthority(t *testing.T){
 p,_,_:=fixturePlan();fence,src:=r32Fixture(p)
 store,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)}
 spec:=specForPiece(p,16384,"r36-fresh-control")
 api:=&TaskAPI{Engine:&PieceTask{Store:store,Admit:fence},Auth:fence}
 prepared:=postAPI(api.Handler(),"/v1/tasks/prepare",taskEnvelope{Spec:spec,Plan:p},r32Token,nil)
 status:=postAPI(api.Handler(),"/v1/tasks/status",taskStatus{Spec:spec},r32Token,nil)
 if prepared.Code!=200||status.Code!=200||src.grantCount()!=4{
  t.Fatalf("fresh grant duplicated readback invalid: prepare=%d status=%d checks=%d",prepared.Code,status.Code,src.grantCount())
 }
 t.Log("R36_HEALTHY external_grant_read_count=4 verified_no_implicit_acquisition=true")
}
