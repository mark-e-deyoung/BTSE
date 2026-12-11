// R29 source-safe HTTP research adapter for one canonical durable task journal.
// End-user HTTP can prepare, query and cancel. Acquisition remains worker-only.
// Identity adapter is externally owned (HLIB in production); no fallback token,
// production credential issuer, or public-swarm connection is provided here.
package task

import (
 "context"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "net/url"
 "strings"
)
type Caller struct {
 Subject string
 Target string
 Manifest string
 Access string
 Grant string
 Epoch uint64
}
type RequestAuthenticator interface {
 Authenticate(context.Context,string)(Caller,error)
}
type TaskAPI struct {
 Engine *PieceTask
 Auth RequestAuthenticator
}
type taskEnvelope struct {
 Spec Spec
 Plan PiecePlan
}
type taskStatus struct {
 Spec Spec
}
func (api *TaskAPI)Handler()http.Handler{
 mux:=http.NewServeMux()
 mux.HandleFunc("/v1/capabilities",func(w http.ResponseWriter,r *http.Request){
  if r.Method!=http.MethodGet {w.Header().Set("Allow","GET");taskFailure(w,405,"METHOD_NOT_ALLOWED");return}
  writeTaskJSON(w,200,map[string]any{
   "version":"r29-research-v0","mode":"disabled-by-default-fixture-only",
   "acquisition_api":false,"actions":[]string{"prepare","status","cancel"},
   "audiences":[]string{"automation","agent","human-via-bce"},
   "identity_authority":"EXTERNAL_REQUIRED","transport_authority":"WORKER_ONLY"})
 })
 mux.HandleFunc("/v1/tasks/prepare",func(w http.ResponseWriter,r *http.Request){
  if r.Method!=http.MethodPost {w.Header().Set("Allow","POST");taskFailure(w,405,"METHOD_NOT_ALLOWED");return}
  caller,ok:=api.admit(w,r);if !ok{return}
  var q taskEnvelope
  if !taskDecode(w,r,&q){return}
  if !callerMatches(caller,q.Spec.Scope) || q.Plan.Scope!=q.Spec.Scope {taskFailure(w,403,"SCOPE_DENIED");return}
  receipt,err:=api.Engine.Prepare(r.Context(),q.Spec,q.Plan)
  if err!=nil{taskError(w,err);return}
  // A grant can change while the journal persists QUEUED. Never report
  // admitted success without rechecking the upstream owner. The worker
  // independently rechecks before every effect, and a persisted QUEUED
  // after revocation cannot be retried under that stale grant.
  if err:=api.Engine.Admit.Check(r.Context(),q.Spec);err!=nil{taskFailure(w,403,"ADMISSION_CHANGED_DURING_PREPARE");return}
  writeTaskJSON(w,200,map[string]any{"state":receipt.State,"attempt":receipt.Attempt,"request_id":receipt.Spec.RequestID,
   "acquired_bytes":0,"implicit_acquisition":false})
 })
 mux.HandleFunc("/v1/tasks/status",func(w http.ResponseWriter,r *http.Request){
  if r.Method!=http.MethodPost {w.Header().Set("Allow","POST");taskFailure(w,405,"METHOD_NOT_ALLOWED");return}
  caller,ok:=api.admit(w,r);if !ok{return}
  var q taskStatus
  if !taskDecode(w,r,&q){return}
  if !callerMatches(caller,q.Spec.Scope){taskFailure(w,403,"SCOPE_DENIED");return}
  if err:=api.Engine.Admit.Check(r.Context(),q.Spec);err!=nil{taskFailure(w,403,"ADMISSION_DENIED");return}
  record,err:=api.Engine.Store.Status(q.Spec)
  if err!=nil{taskError(w,err);return}
  // The journal and HLIB/provider are different planes. Re-read authoritative
  // grant state after obtaining the journal record, before showing any result.
  // This narrows (but does not eliminate) cross-plane revocation races.
  if err:=api.Engine.Admit.Check(r.Context(),q.Spec);err!=nil{taskFailure(w,403,"ADMISSION_CHANGED_DURING_READ");return}
  writeTaskJSON(w,200,map[string]any{"state":record.State,"attempt":record.Attempt,
   "verified_piece_bytes":record.ChargedBytes,"range_digest":record.Digest,"request_id":q.Spec.RequestID,
   "authorization_scope":"INSPECTED_RANGE_ONLY"})
 })
 mux.HandleFunc("/v1/tasks/cancel",func(w http.ResponseWriter,r *http.Request){
  if r.Method!=http.MethodPost {w.Header().Set("Allow","POST");taskFailure(w,405,"METHOD_NOT_ALLOWED");return}
  caller,ok:=api.admit(w,r);if !ok{return}
  var q taskStatus
  if !taskDecode(w,r,&q){return}
  if !callerMatches(caller,q.Spec.Scope){taskFailure(w,403,"SCOPE_DENIED");return}
  if err:=api.Engine.Admit.Check(r.Context(),q.Spec);err!=nil{taskFailure(w,403,"ADMISSION_DENIED");return}
  if err:=api.Engine.Store.Cancel(q.Spec);err!=nil{taskError(w,err);return}
  writeTaskJSON(w,200,map[string]any{"state":"CANCELLED","request_id":q.Spec.RequestID})
 })
 return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Cache-Control","no-store")
  w.Header().Set("X-Content-Type-Options","nosniff")
  w.Header().Set("Referrer-Policy","no-referrer")
  mux.ServeHTTP(w,r)
 })
}
func callerMatches(c Caller,s Scope)bool{
 return c.Subject!=""&&c.Subject==s.Subject&&c.Target==s.Target&&c.Manifest==s.Manifest&&c.Access==s.Access&&c.Grant==s.Grant&&c.Epoch==s.Epoch&&c.Epoch>0
}
func (api *TaskAPI)admit(w http.ResponseWriter,r *http.Request)(Caller,bool){
 if api==nil||api.Auth==nil||api.Engine==nil||api.Engine.Store==nil||api.Engine.Admit==nil{
  taskFailure(w,503,"EXTERNAL_AUTHORITY_UNAVAILABLE");return Caller{},false
 }
 if r.Header.Get("Content-Type")!="application/json"||r.Header.Get("X-BTSE-Intent")!="task-v1"{
  taskFailure(w,403,"EXPLICIT_INTENT_REQUIRED");return Caller{},false
 }
 if site:=r.Header.Get("Sec-Fetch-Site");site!=""&&site!="same-origin"&&site!="none"{
  taskFailure(w,403,"CROSS_ORIGIN_DENIED");return Caller{},false
 }
 if origin:=r.Header.Get("Origin");origin!=""{
  u,err:=url.Parse(origin)
  if err!=nil||u.Host!=r.Host||u.User!=nil||u.Path!=""||u.RawQuery!=""||u.Fragment!=""||
   (u.Scheme!="http"&&u.Scheme!="https") {taskFailure(w,403,"CROSS_ORIGIN_DENIED");return Caller{},false}
 }
 auth:=r.Header.Get("Authorization")
 if !strings.HasPrefix(auth,"Bearer ")||len(auth)<16||len(auth)>4096||strings.ContainsAny(auth,"\r\n"){
  taskFailure(w,401,"UNAUTHENTICATED");return Caller{},false
 }
 who,err:=api.Auth.Authenticate(r.Context(),strings.TrimPrefix(auth,"Bearer "))
 if err!=nil||who.Subject==""||who.Grant==""||who.Epoch==0{taskFailure(w,401,"UNAUTHENTICATED");return Caller{},false}
 return who,true
}
func taskDecode(w http.ResponseWriter,r *http.Request,out any)bool{
 r.Body=http.MaxBytesReader(w,r.Body,256<<10);defer r.Body.Close()
 decoder:=json.NewDecoder(r.Body);decoder.DisallowUnknownFields()
 if err:=decoder.Decode(out);err!=nil{
  taskFailure(w,400,"INVALID_REQUEST");return false
 }
 var extra any
 if err:=decoder.Decode(&extra);!errors.Is(err,io.EOF){
  taskFailure(w,400,"TRAILING_REQUEST");return false
 }
 return true
}
func writeTaskJSON(w http.ResponseWriter,status int,v any){
 w.Header().Set("Content-Type","application/json")
 w.WriteHeader(status)
 _=json.NewEncoder(w).Encode(v)
}
func taskFailure(w http.ResponseWriter,status int,code string){
 writeTaskJSON(w,status,map[string]any{"error":code,"retry_automatically":false})
}
func taskError(w http.ResponseWriter,err error){
 switch {
 case errors.Is(err,ErrAuthority):taskFailure(w,403,"STALE_OR_DENIED_AUTHORITY")
 case errors.Is(err,ErrPlan):taskFailure(w,422,"UNVERIFIED_PLAN_OR_BUDGET")
 case errors.Is(err,ErrConflict):taskFailure(w,409,"IDEMPOTENCY_CONFLICT")
 case errors.Is(err,ErrState):taskFailure(w,409,"TASK_STATE_CONFLICT")
 case errors.Is(err,ErrPiece):taskFailure(w,422,"PIECE_UNVERIFIED")
 default:taskFailure(w,500,"TASK_OPERATION_UNRESOLVED")
 }
}
