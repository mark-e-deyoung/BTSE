// Package planner is an isolated R25 advisory research reference. It performs no IO.
package planner

import (
 "errors"
 "fmt"
 "sort"
)
type Scope struct { Target, Manifest, Access string; Epoch uint64 }
type Candidate struct { ID string; Utility int64; Pieces []int }
type Request struct {
 Scope Scope
 Candidates []Candidate
 PieceBytes []int64
 WarmPieces []int
 WarmScope Scope
 BudgetBytes int64
 MaxVisits int
}
type Result struct {
 IDs []string
 Utility int64
 ChargedBytes int64
 BaselineUtility int64
 UpperBound int64
 Visits int
 ProvenUtility bool
 Status string
}
type item struct { id string; utility int64; pieces uint64 }
func Solve(q Request) (Result,error) {
 if len(q.Candidates)==0 || len(q.Candidates)>22 || len(q.PieceBytes)==0 || len(q.PieceBytes)>64 {
  return Result{},errors.New("invalid candidate or piece count")
 }
 if q.MaxVisits<1 || q.MaxVisits>1000000 || q.BudgetBytes<0 || q.BudgetBytes>(1<<38) {
  return Result{},errors.New("invalid deterministic work or byte budget")
 }
 if len(q.WarmPieces)>0 && (q.Scope.Target=="" || q.Scope.Manifest=="" || q.Scope.Access=="" || q.Scope.Epoch==0 || q.WarmScope!=q.Scope) {
  return Result{},errors.New("warm piece scope is unverified or stale")
 }
 var allBytes int64
 for _,b:=range q.PieceBytes {
  if b<=0 || b>(1<<30) { return Result{},errors.New("invalid verified piece length") }
  allBytes+=b
 }
 a:=make([]item,0,len(q.Candidates))
 for _,c:=range q.Candidates {
  if c.ID=="" || c.Utility<=0 || c.Utility>1000000 { return Result{},errors.New("invalid candidate identity/utility") }
  var mask uint64
  for _,p:=range c.Pieces {
   if p<0 || p>=len(q.PieceBytes) { return Result{},fmt.Errorf("candidate %q has invalid piece",c.ID) }
   mask|=uint64(1)<<uint(p)
  }
  if mask==0 { return Result{},errors.New("candidate has no verified piece closure") }
  a=append(a,item{c.ID,c.Utility,mask})
 }
 sort.Slice(a,func(i,j int)bool{return a[i].id<a[j].id})
 for i:=1;i<len(a);i++ {if a[i].id==a[i-1].id{return Result{},errors.New("duplicate candidate identity")}}
 var warm uint64
 seenWarm:=map[int]bool{}
 for _,p:=range q.WarmPieces {
  if p<0 || p>=len(q.PieceBytes) || seenWarm[p] {return Result{},errors.New("invalid or duplicate warm piece")}
  seenWarm[p]=true;warm|=uint64(1)<<uint(p)
 }
 charge:=func(mask uint64)int64{
  mask &^=warm
  var b int64
  for i,c:=range q.PieceBytes {if mask&(uint64(1)<<uint(i))!=0 {b+=c}}
  return b
 }
 var full uint64
 var total int64
 for _,c:=range a {full|=c.pieces;total+=c.utility}
 selectedIDs:=func(mask uint64)[]string{
  ids:=[]string{}
  for i,c:=range a {if mask&(uint64(1)<<uint(i))!=0 {ids=append(ids,c.id)}}
  return ids
 }
 if charge(full)<=q.BudgetBytes {
  return Result{IDs:selectedIDs((uint64(1)<<uint(len(a)))-1),Utility:total,ChargedBytes:charge(full),BaselineUtility:total,UpperBound:total,ProvenUtility:true,Status:"PROVEN_ALL_FIT"},nil
 }
 greedy:=func(marginal bool)(uint64,uint64,int64) {
  var selected,used uint64
  var score int64
  for {
   best:=-1
   var bestExtra int64
   for i,c:=range a {
    if selected&(uint64(1)<<uint(i))!=0 {continue}
    added:=used|c.pieces
    if charge(added)>q.BudgetBytes {continue}
    extra:=charge(added)-charge(used)
    if best<0 {best=i;bestExtra=extra;continue}
    x:=a[best]
    choose:=false
    if !marginal {
     choose=c.utility>x.utility || (c.utility==x.utility && c.id<x.id)
    }else{
     switch {
     case extra==0 && bestExtra!=0: choose=true
     case extra!=0 && bestExtra==0: choose=false
     case extra==0 && bestExtra==0: choose=c.utility>x.utility || (c.utility==x.utility && c.id<x.id)
     default:
      l,r:=c.utility*bestExtra,x.utility*extra // products bounded by validation
      choose=l>r || (l==r && (c.utility>x.utility || (c.utility==x.utility && c.id<x.id)))
     }
    }
    if choose {best=i;bestExtra=extra}
   }
   if best<0 {break}
   selected|=uint64(1)<<uint(best)
   used|=a[best].pieces
   score+=a[best].utility
  }
  return selected,used,score
 }
 rankMask,rankPieces,rankScore:=greedy(false)
 marginalMask,marginalPieces,marginalScore:=greedy(true)
 bestMask,bestPieces,bestScore:=rankMask,rankPieces,rankScore
 isBetter:=func(sel,pieces uint64,score int64)bool{
  if score!=bestScore {return score>bestScore}
  c,b:=charge(pieces),charge(bestPieces)
  return c<b || (c==b && sel<bestMask)
 }
 if isBetter(marginalMask,marginalPieces,marginalScore) {
  bestMask,bestPieces,bestScore=marginalMask,marginalPieces,marginalScore
 }
 baseline:=bestScore
 suffix:=make([]int64,len(a)+1)
 for i:=len(a)-1;i>=0;i-- {suffix[i]=suffix[i+1]+a[i].utility}
 visits:=0
 cutoffBound:=int64(0)
 var search func(int,uint64,uint64,int64)
 search=func(i int,sel,pieces uint64,score int64){
  bound:=score+suffix[i]
  if bound<bestScore{return}
  if visits>=q.MaxVisits {
   if bound>cutoffBound {cutoffBound=bound}
   return
  }
  visits++
  if i==len(a) {
   if isBetter(sel,pieces,score){bestMask,bestPieces,bestScore=sel,pieces,score}
   return
  }
  next:=pieces|a[i].pieces
  if charge(next)<=q.BudgetBytes {
   search(i+1,sel|(uint64(1)<<uint(i)),next,score+a[i].utility)
  }
  search(i+1,sel,pieces,score)
 }
 search(0,0,0,0)
 upper:=bestScore
 if cutoffBound>upper {upper=cutoffBound}
 proven:=upper==bestScore
 status:="PROVEN_UTILITY"
 if !proven {status="INCOMPLETE_BOUNDED"}
 return Result{IDs:selectedIDs(bestMask),Utility:bestScore,ChargedBytes:charge(bestPieces),BaselineUtility:baseline,UpperBound:upper,Visits:visits,ProvenUtility:proven,Status:status},nil
}
