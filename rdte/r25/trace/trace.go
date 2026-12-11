// Package trace validates only the shape of generated causal evidence.
// It is NOT a credential verifier or proof that real cross-plane actions occurred.
package trace

import ("errors";"fmt")
type Event struct {
 ID, Parent, Kind, Plane, TraceID string
 Target, Manifest, Access string
 Epoch uint64
 Subject, Grant string
 Budget, Charge int64
 Evidence, Outcome, Statement string
}
type Result struct {
 TraceID, Terminal string
 EffectKnown bool
 ChargedBytes int64
 Stages int
}
// Each transition must name the immediately preceding event, not a time-based guess.
var kinds=[]string{"OBSERVATION","PLAN","IDENTITY","ADMISSION","FENCE","EFFECT","RECEIPT","PRESENTATION"}
var planes=[]string{"BCE","BTSE","HLIB","BTSE","RESOURCE","RESOURCE","BTSE","BCE"}
func Validate(events []Event)(Result,error){
 if len(events)!=len(kinds){return Result{},errors.New("incomplete or excess causal event chain")}
 seen:=map[string]bool{}
 first:=events[0]
 if first.TraceID=="" || first.Target=="" || first.Manifest=="" || first.Access=="" || first.Epoch==0 {
  return Result{},errors.New("missing initial immutable identity")
 }
 for i,e:=range events {
  if e.ID=="" || seen[e.ID] {return Result{},fmt.Errorf("missing or duplicate event id at %d",i)}
  seen[e.ID]=true
  if e.Kind!=kinds[i] || e.Plane!=planes[i] {return Result{},fmt.Errorf("illegal plane/stage at %d",i)}
  if e.TraceID!=first.TraceID || e.Target!=first.Target || e.Manifest!=first.Manifest ||
   e.Access!=first.Access || e.Epoch!=first.Epoch {return Result{},fmt.Errorf("causal identity drift at %d",i)}
  if i==0 {if e.Parent!=""{return Result{},errors.New("observation cannot inherit authority")}}else{
   if e.Parent!=events[i-1].ID{return Result{},fmt.Errorf("missing exact causal parent at %d",i)}
  }
  if i==0 {
   if e.Budget!=0 {return Result{},errors.New("observation cannot silently set an acquisition budget")}
  }else if e.Budget!=events[1].Budget {return Result{},fmt.Errorf("budget changed at %d",i)}
  if i==1 && e.Budget<=0 {return Result{},errors.New("plan must have a positive hard budget")}
  if i<2 && (e.Subject!="" || e.Grant!="") {return Result{},errors.New("unverified subject/grant before identity")}
  if i>=2 && e.Subject=="" {return Result{},fmt.Errorf("missing identity at %d",i)}
  if i>2 && e.Subject!=events[2].Subject {return Result{},fmt.Errorf("identity drift at %d",i)}
  if i<3 && e.Grant!="" {return Result{},errors.New("grant before admission")}
  if i>=3 && (e.Grant=="" || e.Grant!=events[3].Grant) {return Result{},fmt.Errorf("missing or drifted grant at %d",i)}
  if i<5 && (e.Charge!=0 || e.Evidence!="" || e.Outcome!="") {return Result{},errors.New("premature claim of effect")}
  if i>4 && (e.Charge<0 || e.Charge>e.Budget){return Result{},fmt.Errorf("unbounded effect charge at %d",i)}
 }
 effect,receipt,view:=events[5],events[6],events[7]
 if effect.Outcome!="COMMITTED" && effect.Outcome!="UNKNOWN" {return Result{},errors.New("unsupported effect result")}
 if effect.Outcome=="COMMITTED" && effect.Evidence==""{return Result{},errors.New("committed effect lacks witness")}
 if effect.Outcome=="UNKNOWN" && effect.Evidence!=""{return Result{},errors.New("unknown cannot carry completed receipt evidence")}
 if receipt.Outcome!=effect.Outcome || view.Outcome!=effect.Outcome ||
  receipt.Charge!=effect.Charge || view.Charge!=effect.Charge ||
  receipt.Evidence!=effect.Evidence || view.Evidence!=effect.Evidence {
  return Result{},errors.New("receipt/presentation promoted or changed effect")
 }
 if view.Statement!="SOURCE_CLAIM" && view.Statement!="MEASURED" {
  return Result{},errors.New("presentation must distinguish claims and measurements")
 }
 if view.Statement=="MEASURED" && effect.Outcome!="COMMITTED" {
  return Result{},errors.New("unknown effect cannot be presented as measured")
 }
 for i:=0;i<7;i++{if events[i].Statement!=""{return Result{},errors.New("downstream statement assigned before presentation")}}
 return Result{TraceID:first.TraceID,Terminal:effect.Outcome,EffectKnown:effect.Outcome=="COMMITTED",ChargedBytes:effect.Charge,Stages:len(kinds)},nil
}
