package bridge

import (
 "crypto/sha256"
 "encoding/json"
 "fmt"
 "sort"
 "strings"
 "testing"
)

// This is an offline negative-path research crosswalk, NOT an adopted CSA
// schema/adapter or a producer of accepted Concept Authority.
type SourceEvent struct {
 Tenant, Scope, SourceID, NativeID, Revision, State string
 Language, Script, Ancestry, ContentDigest string
 Complete, Authorized bool
}
type ResearchRecord struct {
 RecordID string
 Kind string
 SourceState string
 SourceRevision string
 Language string
 Script string
 Ancestry string
 Digest string
 AuthorityStatus string
 Reason string
}
func lower(e SourceEvent)(ResearchRecord,error){
 if e.Tenant==""||e.Scope==""||e.SourceID==""||e.NativeID==""||e.Revision=="" {return ResearchRecord{},fmt.Errorf("scoped native identity and revision required")}
 if strings.ContainsAny(e.SourceID,"\x00")||strings.ContainsAny(e.NativeID,"\x00") {return ResearchRecord{},fmt.Errorf("invalid native identity delimiter")}
 if e.Language==""||e.Script=="" {return ResearchRecord{},fmt.Errorf("source language/script provenance required")}
 if !e.Authorized {return ResearchRecord{},fmt.Errorf("source acquisition not admitted")}
 key:=e.Tenant+"\x00"+e.Scope+"\x00"+e.SourceID+"\x00"+e.NativeID
 id:=fmt.Sprintf("fcde-source:%x",sha256.Sum256([]byte(key)))
 r:=ResearchRecord{RecordID:id,SourceState:e.State,SourceRevision:e.Revision,Language:e.Language,Script:e.Script,Ancestry:e.Ancestry,Digest:e.ContentDigest,AuthorityStatus:"RESEARCH_EVIDENCE"}
 switch e.State {
 case "present":
  if e.ContentDigest=="" {return ResearchRecord{},fmt.Errorf("present without source-bound content digest")}
  r.Kind="OBSERVATION";r.Reason="source-reported present; no possession/semantic claim"
 case "deleted":
  r.Kind="OBSERVATION";r.Reason="native tombstone; separate from unavailable"
 case "inaccessible":
  r.Kind="OBSERVATION";r.Reason="source inaccessible; absence not established"
 case "native-no-match":
  if !e.Complete {r.Kind="FAILURE";r.Reason="native no-match without attested complete scope"}
  if e.Complete {r.Kind="NO_RESULT";r.Reason="source-reported no-match for bounded complete scope"}
 case "provider-error","incomplete","unknown-delivery":
  r.Kind="FAILURE";r.Reason="coverage and absence remain unknown"
 default:
  return ResearchRecord{},fmt.Errorf("unknown native state %q",e.State)
 }
 return r,nil
}
func packet(events []SourceEvent)([]ResearchRecord,string,error) {
 out:=make([]ResearchRecord,0,len(events))
 seen:=map[string]ResearchRecord{}
 for _,e:=range events {
  r,err:=lower(e);if err!=nil{return nil,"",err}
  if old,ok:=seen[r.RecordID];ok {
   if old!=r {return nil,"",fmt.Errorf("same scoped native ID conflicts; quarantine needed")}
   continue
  }
  seen[r.RecordID]=r;out=append(out,r)
 }
 sort.Slice(out,func(i,j int)bool{return out[i].RecordID<out[j].RecordID})
 blob,err:=json.Marshal(out);if err!=nil{return nil,"",err}
 return out,fmt.Sprintf("sha256:%x",sha256.Sum256(blob)),nil
}
func base()SourceEvent{
 return SourceEvent{Tenant:"fictional-tenant",Scope:"publication-metadata",SourceID:"fictional-oai",NativeID:"urn:fictional:a",Revision:"2026-12-11",State:"present",Language:"th",Script:"Thai",Ancestry:"publisher-a",ContentDigest:"sha256:synthetic",Complete:true,Authorized:true}
}
func TestTerminalKindsNeverSelfPromote(t *testing.T) {
 cases:=[]struct{state string;complete bool;want string}{
  {"present",true,"OBSERVATION"},
  {"deleted",true,"OBSERVATION"},
  {"inaccessible",false,"OBSERVATION"},
  {"native-no-match",true,"NO_RESULT"},
  {"native-no-match",false,"FAILURE"},
  {"provider-error",true,"FAILURE"},
  {"incomplete",false,"FAILURE"},
  {"unknown-delivery",false,"FAILURE"},
 }
 for _,c:=range cases {
  e:=base();e.State=c.state;e.Complete=c.complete
  got,err:=lower(e);if err!=nil{t.Fatal(err)}
  if got.Kind!=c.want||got.AuthorityStatus!="RESEARCH_EVIDENCE" {t.Fatalf("%s=>%+v",c.state,got)}
  if got.Language!="th"||got.Script!="Thai" {t.Fatal("language and script dropped")}
 }
 t.Log("R6_CSA_TERMINAL_CROSSWALK_NEGATIVES_PASS")
}
func TestDeterministicPacketAndConflictHold(t *testing.T) {
 a:=base();b:=base();b.NativeID="urn:fictional:b";b.State="deleted";b.ContentDigest=""
 first,d1,err:=packet([]SourceEvent{a,b});if err!=nil{t.Fatal(err)}
 other,d2,err:=packet([]SourceEvent{b,a,a});if err!=nil{t.Fatal(err)}
 if d1!=d2||len(first)!=2||len(other)!=2 {t.Fatalf("idempotent packet changed %v %v",d1,d2)}
 drift:=a;drift.Revision="2026-12-12";drift.ContentDigest="sha256:changed"
 if v,_,err:=packet([]SourceEvent{a,drift});err==nil||v!=nil {t.Fatalf("contradictory scoped source event silently merged: %+v",v)}
 t.Log("R6_SCOPED_CUSTODY_AND_CONFLICT_PASS")
}
func TestNoUserContextLeakOrImplicitAuthority(t *testing.T) {
 e:=base();e.NativeID="https://invalid.example/not-a-user-history";e.Ancestry="unknown"
 r,err:=lower(e);if err!=nil{t.Fatal(err)}
 b,err:=json.Marshal(r);if err!=nil{t.Fatal(err)}
 for _,forbidden:=range []string{"user_profile","policy_context","preference_profile","raw_query","PROMOTED","ACCEPTED"}{
  if strings.Contains(string(b),forbidden){t.Fatalf("forbidden material: %s",forbidden)}
 }
 if r.Ancestry!="unknown" {t.Fatalf("unknown ancestry promoted %+v",r)}
 e.Authorized=false
 if _,err:=lower(e);err==nil{t.Fatal("denied source accepted")}
 t.Log("R6_SOURCE_PRIVACY_AND_AUTHORITY_HOLD_PASS")
}
func TestNoResultCannotComeFromHTTPError(t *testing.T) {
 e:=base();e.State="provider-error";e.ContentDigest="";e.Complete=true
 r,err:=lower(e);if err!=nil||r.Kind!="FAILURE" {t.Fatalf("provider failure promoted %+v %v",r,err)}
 t.Log("R6_FAILURE_NOT_EMPTY_PASS")
}
