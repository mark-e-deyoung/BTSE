package release

import (
 "fmt"
 "sort"
 "strings"
 "testing"
)

// A source-safe gate MODEL for reviewing release dependencies. This is not a
// product deployment authorizer, HLIB credential, or current site census.
type Evidence struct {
 Gate string
 Origin string // fixture, native-disposable, physical-site, explicit-owner
 Head string
 Receipt string
 Valid bool
}
type requirement struct {Gate,Origin string}
var ioc=[]requirement{
 {"bitmagnet-readonly-corpus","native-disposable"},
 {"bce-browser-api-cli","native-disposable"},
 {"searxng-private-ingress","native-disposable"},
 {"gateway-fail-closed-egress","physical-site"},
 {"preserved-state-backup-rollback","physical-site"},
 {"authenticated-private-access","physical-site"},
 {"explicit-cutover-approval","explicit-owner"},
}
var federated=[]requirement{
 {"two-native-families","native-disposable"},
 {"csa-loss-aware-contract","native-disposable"},
 {"cpe-authority-refusal","native-disposable"},
 {"btse-scoped-reconnaissance","physical-site"},
 {"federated-source-rights","explicit-owner"},
}
func requirements(milestone string)([]requirement,error){
 switch milestone{
 case "ioc":return append([]requirement(nil),ioc...),nil
 case "federated-mvp":return append(append([]requirement(nil),ioc...),federated...),nil
 default:return nil,fmt.Errorf("unknown release milestone")
 }
}
func evaluate(milestone string,evidence []Evidence)([]string,error){
 reqs,err:=requirements(milestone);if err!=nil{return nil,err}
 lookup:=map[string]Evidence{}
 clashes:=map[string]bool{}
 for _,e:=range evidence{
  if e.Gate==""{continue}
  if prior,ok:=lookup[e.Gate];ok && prior!=e {clashes[e.Gate]=true}
  lookup[e.Gate]=e
 }
 blockers:=[]string{}
 for _,r:=range reqs {
  e,ok:=lookup[r.Gate]
  switch{
  case clashes[r.Gate]:blockers=append(blockers,r.Gate+":conflicting-receipts")
  case !ok:blockers=append(blockers,r.Gate+":missing")
  case !e.Valid:blockers=append(blockers,r.Gate+":failed-or-unreviewed")
  case e.Origin!=r.Origin:blockers=append(blockers,r.Gate+":wrong-evidence-venue")
  case e.Head==""||e.Receipt=="":blockers=append(blockers,r.Gate+":untraceable")
  }
 }
 sort.Strings(blockers)
 return blockers,nil
}
func modelEvidence()[]Evidence{
 x:=[]Evidence{}
 for _,r:=range append(append([]requirement{},ioc...),federated...) {
  x=append(x,Evidence{Gate:r.Gate,Origin:r.Origin,Head:"fictional-sha",Receipt:"synthetic-receipt",Valid:true})
 }
 return x
}
func without(src []Evidence,key string)[]Evidence{
 out:=[]Evidence{}
 for _,e:=range src {if e.Gate!=key {out=append(out,e)}}
 return out
}
func TestIOCDoesNotWaitForOptionalFCDE(t *testing.T) {
 // This is a hypothetical complete fixture, NOT actual qualified site proof.
 x:=modelEvidence()
 for _,r:=range federated{x=without(x,r.Gate)}
 blocks,err:=evaluate("ioc",x)
 if err!=nil||len(blocks)!=0 {t.Fatalf("optional source families block IOC %v %v",blocks,err)}
 fed,err:=evaluate("federated-mvp",x)
 if err!=nil||len(fed)!=len(federated) {t.Fatalf("federation incorrectly released %v %v",fed,err)}
 t.Log("R6_RELEASE_CRITICAL_PATH_SEGREGATION_PASS")
}
func TestSyntheticCannotStandInForPhysicalGate(t *testing.T) {
 x:=modelEvidence()
 for i,e:=range x {if e.Gate=="gateway-fail-closed-egress" {x[i].Origin="fixture"}}
 got,err:=evaluate("ioc",x)
 if err!=nil||len(got)!=1||!strings.Contains(got[0],"wrong-evidence-venue") {t.Fatalf("fixture accepted as physical attestation %v %v",got,err)}
 t.Log("R6_PHYSICAL_GATE_NOT_SYNTHETIC_PASS")
}
func TestMissingEvidenceAndOwnerSignoffBlock(t *testing.T) {
 x:=without(modelEvidence(),"explicit-cutover-approval")
 x=without(x,"authenticated-private-access")
 got,err:=evaluate("ioc",x)
 if err!=nil||len(got)!=2 {t.Fatalf("missing required gate accepted %v %v",got,err)}
 t.Log("R6_OPERATOR_AUTH_AND_APPROVAL_HOLD_PASS")
}
func TestConflictingAndUntraceableEvidenceBlock(t *testing.T) {
 x:=modelEvidence()
 altered:=x[0];altered.Head="conflicting-fictional-head"
 x=append(x,altered)
 for i,e:=range x {if e.Gate=="bce-browser-api-cli" {x[i].Receipt=""}}
 got,err:=evaluate("ioc",x)
 if err!=nil||len(got)!=2 {t.Fatalf("contradictory/untraceable evidence accepted %v %v",got,err)}
 t.Log("R6_EXACT_HEAD_AND_CONFLICT_HOLD_PASS")
}
func TestUnknownReleaseCannotInheritApproval(t *testing.T){
 if _,err:=evaluate("production-anything",modelEvidence());err==nil{t.Fatal("undeclared release milestone accepted")}
 t.Log("R6_UNKNOWN_RELEASE_REFUSAL_PASS")
}
