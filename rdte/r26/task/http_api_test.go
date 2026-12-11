package task
import(
 "bytes"
 "context"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
)
type fixtureIdentity struct{expected Caller}
func(a fixtureIdentity)Authenticate(_ context.Context,bearer string)(Caller,error){
 if bearer!="fixture-token-issuer-01"{return Caller{},ErrAuthority}
 return a.expected,nil
}
func apiFixture(t *testing.T)(*TaskAPI,PiecePlan,Spec,*measuredReader){
 t.Helper();p,raw,_:=fixturePlan();st,err:=Open(t.TempDir())
 if err!=nil{t.Fatal(err)}
 api:=&TaskAPI{Engine:&PieceTask{Store:st,Admit:&fixtureAdmission{expected:p.Scope}},
 Auth:fixtureIdentity{expected:Caller{Subject:p.Scope.Subject,Target:p.Scope.Target,Manifest:p.Scope.Manifest,Access:p.Scope.Access,Grant:p.Scope.Grant,Epoch:p.Scope.Epoch}}}
 return api,p,specForPiece(p,16384,"r29-generated"),&measuredReader{data:raw}
}
func postAPI(handler http.Handler,route string,payload any,token string,mutate func(*http.Request)) *httptest.ResponseRecorder {
 raw,_:=json.Marshal(payload)
 req:=httptest.NewRequest(http.MethodPost,route,bytes.NewReader(raw))
 req.Header.Set("Content-Type","application/json")
 req.Header.Set("X-BTSE-Intent","task-v1")
 if token!=""{req.Header.Set("Authorization","Bearer "+token)}
 if mutate!=nil{mutate(req)}
 w:=httptest.NewRecorder()
 handler.ServeHTTP(w,req);return w
}
func TestR29ThreeAudienceSingleTaskControlPlane(t *testing.T){
 api,p,spec,resource:=apiFixture(t)
 h:=api.Handler()
 prepare:=postAPI(h,"/v1/tasks/prepare",taskEnvelope{Spec:spec,Plan:p},"fixture-token-issuer-01",nil)
 if prepare.Code!=200||resource.calls!=0||!strings.Contains(prepare.Body.String(),`"state":"QUEUED"`){
  t.Fatalf("preparation started transfer or failed %d %s",prepare.Code,prepare.Body.String())
 }
 status:=postAPI(h,"/v1/tasks/status",taskStatus{Spec:spec},"fixture-token-issuer-01",nil)
 if status.Code!=200||!strings.Contains(status.Body.String(),`"state":"QUEUED"`){t.Fatalf("queued status %d %s",status.Code,status.Body.String())}
 bytes,receipt,err:=api.Engine.Acquire(context.Background(),spec,p,resource)
 if err!=nil||len(bytes)!=int(p.Length)||receipt.VerifiedPieceBytes!=8089{t.Fatalf("worker acquisition %+v %v",receipt,err)}
 status=postAPI(h,"/v1/tasks/status",taskStatus{Spec:spec},"fixture-token-issuer-01",nil)
 if status.Code!=200||!strings.Contains(status.Body.String(),`"state":"VERIFIED"`)||!strings.Contains(status.Body.String(),"8089"){
  t.Fatalf("completed status %d %s",status.Code,status.Body.String())
 }
 again:=postAPI(h,"/v1/tasks/prepare",taskEnvelope{Spec:spec,Plan:p},"fixture-token-issuer-01",nil)
 if again.Code!=200||resource.calls!=1{t.Fatal("idempotent replay launched new work")}
 spec2:=spec;spec2.RequestID="r29-cancel"
 r:=postAPI(h,"/v1/tasks/prepare",taskEnvelope{Spec:spec2,Plan:p},"fixture-token-issuer-01",nil)
 if r.Code!=200{t.Fatal("second task",r.Body.String())}
 cancel:=postAPI(h,"/v1/tasks/cancel",taskStatus{Spec:spec2},"fixture-token-issuer-01",nil)
 if cancel.Code!=200||!strings.Contains(cancel.Body.String(),"CANCELLED"){t.Fatal("cancel failed",cancel.Body.String())}
 if out:=postAPI(h,"/v1/tasks/cancel",taskStatus{Spec:spec},"fixture-token-issuer-01",nil);out.Code!=409{
  t.Fatal("verified task cancelled",out.Code)
 }
 t.Log("R29_CONTROL prepare_queued=1 status_verified=1 cancel_queued=1 worker_only_acquisition=1 replay_transfers=0")
}
func TestR29IdentityAndBrowserOriginFailsClosed(t *testing.T){
 api,p,spec,reader:=apiFixture(t);h:=api.Handler()
 q:=taskEnvelope{Spec:spec,Plan:p};good:="fixture-token-issuer-01"
 cases:=[]struct{name string;token string;mutate func(*http.Request);status int}{
  {"missing-token","",nil,401},
  {"wrong-token","fixture-untrusted-token",nil,401},
  {"no-intent",good,func(r *http.Request){r.Header.Del("X-BTSE-Intent")},403},
  {"wrong-content-type",good,func(r *http.Request){r.Header.Set("Content-Type","text/plain")},403},
  {"cross-site",good,func(r *http.Request){r.Header.Set("Sec-Fetch-Site","cross-site")},403},
  {"forged-origin",good,func(r *http.Request){r.Header.Set("Origin","http://attacker.invalid")},403},
  {"user-info-origin",good,func(r *http.Request){r.Header.Set("Origin","http://user@example.com")},403},
 }
 for _,c:=range cases{
  t.Run(c.name,func(t *testing.T){
   r:=postAPI(h,"/v1/tasks/prepare",q,c.token,c.mutate)
   if r.Code!=c.status||strings.Contains(r.Body.String(),good){t.Fatalf("invalid request accepted/echoed %d %s",r.Code,r.Body.String())}
  })
 }
 forged:=spec;forged.Scope.Subject="another-subject"
 out:=postAPI(h,"/v1/tasks/prepare",taskEnvelope{Spec:forged,Plan:p},good,nil)
 if out.Code!=403{t.Fatalf("scope-spoof status=%d",out.Code)}
 for _,field:=range []string{"target","manifest","access","grant"}{
  changed:=spec
  switch field{
   case "target":changed.Scope.Target="other-target"
   case "manifest":changed.Scope.Manifest="sha256:other-manifest"
   case "access":changed.Scope.Access="sample"
   case "grant":changed.Scope.Grant="forged-grant"
  }
  response:=postAPI(h,"/v1/tasks/status",taskStatus{Spec:changed},good,nil)
  if response.Code!=403{t.Fatalf("cross-scope authorization accepted %s: %d",field,response.Code)}
 }
 stale:=spec;stale.Scope.Epoch++
 out=postAPI(h,"/v1/tasks/status",taskStatus{Spec:stale},good,nil)
 if out.Code!=403{t.Fatalf("stale epoch accepted=%d",out.Code)}
 if reader.calls!=0{t.Fatal("unauthorized request reached resource")}
 t.Log("R29_SECURITY denied_cases=9 provider_calls=0 origin_token_not_leaked=true")
}
func TestR29MalformedAndAbsentIdentityService(t *testing.T){
 api,p,spec,reader:=apiFixture(t)
 handler:=api.Handler()
 good:="fixture-token-issuer-01"
 for _,body:=range []string{`{"Spec":{}, "Plan":{}, "Unknown":true}`,`{} trailing`,strings.Repeat("x",257<<10)}{
  req:=httptest.NewRequest(http.MethodPost,"/v1/tasks/prepare",strings.NewReader(body))
  req.Header.Set("Content-Type","application/json");req.Header.Set("X-BTSE-Intent","task-v1")
  req.Header.Set("Authorization","Bearer "+good)
  rr:=httptest.NewRecorder();handler.ServeHTTP(rr,req)
  if rr.Code!=400{t.Fatalf("malformed input accepted %d",rr.Code)}
 }
 for _,route:=range []string{"/v1/tasks/prepare","/v1/tasks/status","/v1/tasks/cancel"}{
  r:=httptest.NewRequest(http.MethodGet,route,nil)
  w:=httptest.NewRecorder();handler.ServeHTTP(w,r)
  if w.Code!=405||w.Header().Get("Allow")!="POST"{t.Fatalf("GET on task mutation accepted: %s %d",route,w.Code)}
 }
 r:=httptest.NewRequest(http.MethodPost,"/v1/capabilities",nil)
 w:=httptest.NewRecorder();handler.ServeHTTP(w,r)
 if w.Code!=405||w.Header().Get("Allow")!="GET"{t.Fatalf("POST on capabilities accepted %d",w.Code)}
 api.Auth=nil
 out:=postAPI(api.Handler(),"/v1/tasks/prepare",taskEnvelope{Spec:spec,Plan:p},good,nil)
 if out.Code!=503||reader.calls!=0{t.Fatalf("missing HLIB adapter fail open: %d",out.Code)}
 rr:=httptest.NewRecorder();api.Handler().ServeHTTP(rr,httptest.NewRequest(http.MethodGet,"/v1/capabilities",nil))
 if rr.Code!=200||strings.Contains(rr.Body.String(),p.Scope.Target)||!strings.Contains(rr.Body.String(),`"acquisition_api":false`){
  t.Fatal("public capabilities leaked target or enabled acquisition")
 }
 t.Log("R29_HTTP unknown_fields_trailing_oversize_external_auth_missing_denied=true")
}
