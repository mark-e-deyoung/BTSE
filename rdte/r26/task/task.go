// Package task is an experimental, single-process, stdlib-only durable task journal.
// Offline R26 reference, not a provider, HLIB verifier, cross-process lock,
// trusted piece accountant, or production scheduler.
package task

import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "strings"
 "sync"
)
var (
 ErrAuthority=errors.New("authorization scope stale or denied")
 ErrConflict=errors.New("request identity/specification conflict")
 ErrState=errors.New("state transition denied")
 ErrCorrupt=errors.New("journal integrity mismatch")
)
type Scope struct {
 Subject string
 Target string
 Manifest string
 Access string
 Grant string
 Epoch uint64
}
type Spec struct {
 Scope Scope
 RequestID string
 PlanHash string
 HardBytes int64
}
type Record struct {
 Spec Spec
 State string
 Attempt uint64
 ChargedBytes int64
 Digest string
}
type snapshot struct {
 Version int
 Authority map[string]Scope
 Jobs map[string]Record
}
type envelope struct {
 SHA256 string
 Snapshot snapshot
}
type Store struct {
 mu sync.Mutex
 file string
 state snapshot
 failNext bool // pre-commit test injection only
}
func blank()snapshot{return snapshot{Version:1,Authority:map[string]Scope{},Jobs:map[string]Record{}}}
func key(fields ...string)string{b,_:=json.Marshal(fields);return string(b)}
func authorityKey(s Scope)string{return key(s.Subject,s.Target,s.Access)}
func taskKey(s Spec)string{return key(s.Scope.Subject,s.Scope.Target,s.Scope.Access,s.RequestID)}
func valid(s Scope)bool{
 for _,x:=range []string{s.Subject,s.Target,s.Manifest,s.Access,s.Grant}{
  if x==""||len(x)>256||strings.IndexFunc(x,func(r rune)bool{return r<32})>=0{return false}
 }
 return s.Epoch>0
}
func validSpec(s Spec)bool{
 return valid(s.Scope)&&s.RequestID!=""&&len(s.RequestID)<=64&&
  !strings.ContainsAny(s.RequestID,"\x00\n\r")&&len(s.PlanHash)==64&&
  validHex(s.PlanHash)&&s.HardBytes>0&&s.HardBytes<=64<<20
}
func validHex(s string)bool{_,err:=hex.DecodeString(s);return err==nil}
func Open(dir string)(*Store,error){
 if err:=os.MkdirAll(dir,0700);err!=nil{return nil,err}
 s:=&Store{file:filepath.Join(dir,"tasks.json"),state:blank()}
 raw,err:=os.ReadFile(s.file)
 if errors.Is(err,os.ErrNotExist){return s,nil}
 if err!=nil{return nil,err}
 var env envelope
 if err:=json.Unmarshal(raw,&env);err!=nil{return nil,fmt.Errorf("%w: malformed snapshot",ErrCorrupt)}
 canonical,err:=json.Marshal(env.Snapshot);if err!=nil{return nil,err}
 h:=sha256.Sum256(canonical)
 if env.SHA256!=hex.EncodeToString(h[:])||env.Snapshot.Version!=1||
  env.Snapshot.Authority==nil||env.Snapshot.Jobs==nil{return nil,ErrCorrupt}
 s.state=env.Snapshot
 return s,nil
}
func(s *Store)persist(x snapshot)error{
 if s.failNext{s.failNext=false;return errors.New("injected pre-commit failure")}
 raw,err:=json.Marshal(x);if err!=nil{return err}
 h:=sha256.Sum256(raw)
 body,err:=json.Marshal(envelope{SHA256:hex.EncodeToString(h[:]),Snapshot:x});if err!=nil{return err}
 dir:=filepath.Dir(s.file)
 f,err:=os.CreateTemp(dir,".tasks-pending-*");if err!=nil{return err}
 name:=f.Name();defer os.Remove(name)
 if err=f.Chmod(0600);err!=nil{f.Close();return err}
 if _,err=f.Write(append(body,'\n'));err!=nil{f.Close();return err}
 if err=f.Sync();err!=nil{f.Close();return err}
 if err=f.Close();err!=nil{return err}
 if err=os.Rename(name,s.file);err!=nil{return err}
 d,err:=os.Open(dir);if err!=nil{return err}
 defer d.Close()
 return d.Sync()
}
func(s *Store)edit(fn func(*snapshot)error)error{
 s.mu.Lock();defer s.mu.Unlock()
 raw,err:=json.Marshal(s.state);if err!=nil{return err}
 var next snapshot
 if err=json.Unmarshal(raw,&next);err!=nil{return err}
 if err=fn(&next);err!=nil{return err}
 if err=s.persist(next);err!=nil{return err}
 s.state=next;return nil
}
func(s *Store)authenticated(x *snapshot,scope Scope)bool{
 current,ok:=x.Authority[authorityKey(scope)]
 return ok&&current==scope
}
func(s *Store)Grant(scope Scope)error{
 if !valid(scope){return ErrAuthority}
 return s.edit(func(x *snapshot)error{
  k:=authorityKey(scope)
  if old,ok:=x.Authority[k];ok{
   if scope.Epoch<old.Epoch||(scope.Epoch==old.Epoch&&old!=scope){return ErrAuthority}
   if scope.Epoch==old.Epoch{return nil}
   for jk,r:=range x.Jobs{
    if authorityKey(r.Spec.Scope)==k&&(r.State=="QUEUED"||r.State=="RUNNING"){
     r.State="REVOKED";x.Jobs[jk]=r
    }
   }
  }
  x.Authority[k]=scope;return nil
 })
}
func(s *Store)Submit(spec Spec)(Record,error){
 if !validSpec(spec){return Record{},ErrState}
 var outcome Record
 err:=s.edit(func(x *snapshot)error{
  if !s.authenticated(x,spec.Scope){return ErrAuthority}
  k:=taskKey(spec)
  if previous,ok:=x.Jobs[k];ok{
   if previous.Spec!=spec{return ErrConflict}
   outcome=previous;return nil
  }
  outcome=Record{Spec:spec,State:"QUEUED"};x.Jobs[k]=outcome;return nil
 })
 return outcome,err
}
// Status checks current authority even for a previously VERIFIED result.
func(s *Store)Status(spec Spec)(Record,error){
 s.mu.Lock();defer s.mu.Unlock()
 if !s.authenticated(&s.state,spec.Scope){return Record{},ErrAuthority}
 r,ok:=s.state.Jobs[taskKey(spec)]
 if !ok{return Record{},ErrState}
 if r.Spec!=spec{return Record{},ErrConflict}
 return r,nil
}
func(s *Store)Claim(spec Spec)(uint64,error){
 var attempt uint64
 err:=s.edit(func(x *snapshot)error{
  if !s.authenticated(x,spec.Scope){return ErrAuthority}
  k:=taskKey(spec);r,ok:=x.Jobs[k]
  if !ok||r.Spec!=spec||r.State!="QUEUED"{return ErrState}
  r.State="RUNNING";r.Attempt++;attempt=r.Attempt;x.Jobs[k]=r;return nil
 })
 return attempt,err
}
// The real worker must separately verify piece hashes, native grants and wire charges.
// This fixture cannot authenticate a caller-provided charge.
func(s *Store)Finish(spec Spec,attempt uint64,verifiedBytes []byte,chargedBytes int64)error{
 if len(verifiedBytes)==0||chargedBytes<int64(len(verifiedBytes))||chargedBytes>spec.HardBytes{return ErrState}
 digest:=sha256.Sum256(verifiedBytes)
 return s.edit(func(x *snapshot)error{
  if !s.authenticated(x,spec.Scope){return ErrAuthority}
  k:=taskKey(spec);r,ok:=x.Jobs[k]
  if !ok||r.Spec!=spec||r.Attempt!=attempt||r.State!="RUNNING"{return ErrState}
  r.State="VERIFIED";r.ChargedBytes=chargedBytes;r.Digest=hex.EncodeToString(digest[:]);x.Jobs[k]=r
  return nil
 })
}
func(s *Store)Cancel(spec Spec)error{
 return s.edit(func(x *snapshot)error{
  if !s.authenticated(x,spec.Scope){return ErrAuthority}
  k:=taskKey(spec);r,ok:=x.Jobs[k]
  if !ok||r.Spec!=spec||(r.State!="QUEUED"&&r.State!="RUNNING"){return ErrState}
  r.State="CANCELLED";x.Jobs[k]=r;return nil
 })
}
// Requires exclusive worker ownership established outside this fixture.
// Unknown after crash is never automatically requeued.
func(s *Store)RecoverExclusive()error{
 return s.edit(func(x *snapshot)error{
  for k,r:=range x.Jobs{if r.State=="RUNNING"{r.State="UNKNOWN";x.Jobs[k]=r}}
  return nil
 })
}
