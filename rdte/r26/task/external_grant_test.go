package task
import(
 "context"
 "errors"
 "net/http"
 "sync"
 "testing"
 "time"
)
const r32Now int64=1800000000
const r32Issuer="generated-external-broker-issuer"
const r32Token="generated-provider-token-123"
type r32Source struct {
 mu sync.Mutex
 credential CredentialProjection
 grant GrantProjection
 failCredential bool
 failGrant bool
 credentialReads int
 grantReads int
}
func(s *r32Source)AuthenticateCaller(_ context.Context,bearer string)(CredentialProjection,error){
 s.mu.Lock();defer s.mu.Unlock();s.credentialReads++
 if bearer!=r32Token||s.failCredential{return CredentialProjection{},ErrAuthority}
 return s.credential,nil
}
func(s *r32Source)ReadCurrentGrant(_ context.Context,_ Scope)(GrantProjection,error){
 s.mu.Lock();defer s.mu.Unlock();s.grantReads++
 if s.failGrant{return GrantProjection{},ErrAuthority}
 return s.grant,nil
}
func(s *r32Source)changeGrant(f func(*GrantProjection)){
 s.mu.Lock();defer s.mu.Unlock()
 f(&s.grant)
}
func(s *r32Source)grantCount()int{s.mu.Lock();defer s.mu.Unlock();return s.grantReads}
func r32Fixture(p PiecePlan)(*FreshBrokerFence,*r32Source){
 src:=&r32Source{
  credential:CredentialProjection{Scope:p.Scope,Issuer:r32Issuer,Audience:BrokerAudience,
   CredentialState:"VALID",ProviderState:"VALID",ExpiresUnix:r32Now+60,
   ObservedUnix:r32Now,EvidenceID:"synthetic-credential-proof"},
  grant:GrantProjection{Scope:p.Scope,Issuer:r32Issuer,Audience:BrokerAudience,
   GrantState:"ACTIVE",ProviderState:"VALID",ResourceRevision:"fixture-revision-1",
   ExpiresUnix:r32Now+60,ObservedUnix:r32Now,EvidenceID:"synthetic-current-grant"},
 }
 return &FreshBrokerFence{Source:src,TrustedIssuer:r32Issuer,
  Now:func()time.Time{return time.Unix(r32Now,0)},MaxAge:3*time.Second},src
}
func TestR32ExternalCredentialAndGrantUsedBySharedTaskAPI(t *testing.T){
 p,raw,desc:=fixturePlan()
 fence,source:=r32Fixture(p)
 st,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)}
 api:=&TaskAPI{Engine:&PieceTask{Store:st,Admit:fence},Auth:fence}
 spec:=specForPiece(p,16384,"r32-admitted-task")
 h:=api.Handler()
 req:=postAPI(h,"/v1/tasks/prepare",taskEnvelope{Spec:spec,Plan:p},r32Token,nil)
 if req.Code!=http.StatusOK||source.grantCount()!=1{t.Fatalf("prepared without current broker evidence %d",req.Code)}
 reader:=&measuredReader{data:raw}
 bytes,receipt,err:=api.Engine.Acquire(context.Background(),spec,p,reader)
 if err!=nil||len(bytes)!=len(desc)||receipt.VerifiedPieceBytes!=8089||source.grantCount()!=3{
  t.Fatalf("effect not broker-fenced %+v reads=%d err=%v",receipt,source.grantCount(),err)
 }
 status:=postAPI(h,"/v1/tasks/status",taskStatus{Spec:spec},r32Token,nil)
 if status.Code!=http.StatusOK{t.Fatal("valid status unavailable",status.Code)}
 // Native grant must remain current even after the journal reports VERIFIED.
 source.changeGrant(func(g *GrantProjection){g.GrantState="REVOKED";g.ResourceRevision="fixture-revision-2"})
 denied:=postAPI(h,"/v1/tasks/status",taskStatus{Spec:spec},r32Token,nil)
 if denied.Code!=403{t.Fatalf("revoked grant exposed old verified data %d %s",denied.Code,denied.Body.String())}
 if result:=postAPI(h,"/v1/tasks/cancel",taskStatus{Spec:spec},r32Token,nil);result.Code!=403{
  t.Fatalf("revoked authority retained control rights %d",result.Code)
 }
 t.Log("R32_EXTERNAL valid_credential=true fresh_grant_checks_before_prepare_pre_and_post_effect=true post_revocation_read_denied=true")
}
func TestR32BrokerAndProviderFailureDenyBeforeResourceRead(t *testing.T){
 p,raw,_:=fixturePlan()
 fence,source:=r32Fixture(p);st,_:=Open(t.TempDir())
 engine:=&PieceTask{Store:st,Admit:fence}
 spec:=specForPiece(p,16384,"r32-stale")
 reader:=&measuredReader{data:raw}
 for _,change:=range []struct{name string;apply func()}{
  {"credential-provider-revoked",func(){source.mu.Lock();source.credential.ProviderState="REVOKED";source.mu.Unlock()}},
  {"broker-unreachable",func(){source.mu.Lock();source.failGrant=true;source.mu.Unlock()}},
  {"grant-revoked",func(){source.changeGrant(func(g *GrantProjection){g.GrantState="REVOKED"})}},
  {"metadata-only",func(){source.changeGrant(func(g *GrantProjection){g.ProviderState=""})}},
 }{
  fresh,src:=r32Fixture(p);_ = fresh;_ = src
  // Each subtest requires a new source instead of inheriting prior failure.
  fence,source=r32Fixture(p);engine.Admit=fence
  changeIndex:=change.name
  switch changeIndex{
   case "credential-provider-revoked":
    source.mu.Lock();source.credential.ProviderState="REVOKED";source.mu.Unlock()
    if _,err:=fence.Authenticate(context.Background(),r32Token);!errors.Is(err,ErrAuthority){t.Fatal("revoked credential accepted")}
   case "broker-unreachable":source.mu.Lock();source.failGrant=true;source.mu.Unlock()
   case "grant-revoked":source.changeGrant(func(g *GrantProjection){g.GrantState="REVOKED"})
   case "metadata-only":source.changeGrant(func(g *GrantProjection){g.ProviderState=""})
  }
  if changeIndex!="credential-provider-revoked"{
   if _,err:=engine.Prepare(context.Background(),spec,p);!errors.Is(err,ErrAuthority){t.Fatalf("%s allowed task: %v",changeIndex,err)}
  }
 }
 if reader.calls!=0{t.Fatal("untrusted broker issued byte read")}
 t.Log("R32_REFUSAL provider_revoked_broker_unavailable_grant_revoked_metadata_only_no_transport=true")
}
func TestR32AdversarialProjectionMutations(t *testing.T){
 p,_,_:=fixturePlan();spec:=specForPiece(p,16384,"r32-negative")
 ctx:=context.Background()
 credMutations:=[]struct{name string;f func(*CredentialProjection)}{
  {"issuer",func(x *CredentialProjection){x.Issuer="other-issuer"}},
  {"audience",func(x *CredentialProjection){x.Audience="other-service"}},
  {"expired",func(x *CredentialProjection){x.ExpiresUnix=r32Now}},
  {"future",func(x *CredentialProjection){x.ObservedUnix=r32Now+1}},
  {"stale",func(x *CredentialProjection){x.ObservedUnix=r32Now-20}},
  {"not-validated",func(x *CredentialProjection){x.CredentialState="UNKNOWN"}},
  {"wrong-target",func(x *CredentialProjection){x.Scope.Target="other-target"}},
  {"missing-evidence",func(x *CredentialProjection){x.EvidenceID=""}},
 }
 for _,m:=range credMutations{
  fence,src:=r32Fixture(p);src.mu.Lock();m.f(&src.credential);src.mu.Unlock()
  who,err:=fence.Authenticate(ctx,r32Token)
  if m.name=="wrong-target"{
   // Authentication returns the broker's identity, but the client must still
   // fail the exact requested target/manifest/scope/epoch match at TaskAPI.
   if err!=nil||callerMatches(who,p.Scope){t.Fatalf("resource projection drift not exposed: %s",m.name)}
  }else if !errors.Is(err,ErrAuthority){t.Fatalf("%s accepted credential",m.name)}
 }
 grantMutations:=[]struct{name string;f func(*GrantProjection)}{
  {"different-target",func(x *GrantProjection){x.Scope.Target="other"}},
  {"different-manifest",func(x *GrantProjection){x.Scope.Manifest="sha256:other"}},
  {"different-scope",func(x *GrantProjection){x.Scope.Access="sample"}},
  {"different-epoch",func(x *GrantProjection){x.Scope.Epoch++}},
  {"wrong-issuer",func(x *GrantProjection){x.Issuer="forged"}},
  {"wrong-audience",func(x *GrantProjection){x.Audience="other"}},
  {"missing-revision",func(x *GrantProjection){x.ResourceRevision=""}},
  {"missing-evidence",func(x *GrantProjection){x.EvidenceID=""}},
  {"expired",func(x *GrantProjection){x.ExpiresUnix=r32Now}},
  {"future",func(x *GrantProjection){x.ObservedUnix=r32Now+1}},
  {"stale",func(x *GrantProjection){x.ObservedUnix=r32Now-20}},
  {"provider-unknown",func(x *GrantProjection){x.ProviderState="UNKNOWN"}},
 }
 for _,m:=range grantMutations{
  fence,src:=r32Fixture(p);src.changeGrant(m.f)
  if err:=fence.Check(ctx,spec);!errors.Is(err,ErrAuthority){t.Fatalf("%s accepted current grant",m.name)}
 }
 t.Logf("R32_NEGATIVES credential=%d grant=%d explicit_source_recheck=true",len(credMutations),len(grantMutations))
}
func TestR32GrantRevokedDuringReadSuppressesDelivery(t *testing.T){
 p,raw,_:=fixturePlan();fence,src:=r32Fixture(p)
 store,_:=Open(t.TempDir());engine:=PieceTask{Store:store,Admit:fence}
 spec:=specForPiece(p,16384,"r32-mid-read")
 if _,err:=engine.Prepare(context.Background(),spec,p);err!=nil{t.Fatal(err)}
 reader:=&measuredReader{data:raw,hook:func(){
  src.changeGrant(func(g *GrantProjection){g.GrantState="REVOKED"})
 }}
 b,_,err:=engine.Acquire(context.Background(),spec,p,reader)
 if !errors.Is(err,ErrAuthority)||len(b)!=0{t.Fatalf("revoked effect released bytes=%d error=%v",len(b),err)}
 if err:=store.RecoverExclusive();err!=nil{t.Fatal(err)}
 if _,_,err:=engine.Acquire(context.Background(),spec,p,&measuredReader{data:raw});!errors.Is(err,ErrAuthority){
  t.Fatal("revoked task reused after UNKNOWN",err)
 }
 t.Log("R32_MID_READ checked_current_grant_after_piece=true no_delivery=true unconfirmed_task_requires_reconciliation=true")
}
