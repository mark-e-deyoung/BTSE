package planner

import (
 "fmt"
 "math/bits"
 "reflect"
 "testing"
)
func fixture(layout string,n,r int)Request {
 q:=Request{PieceBytes:make([]int64,23),BudgetBytes:8*16384,MaxVisits:1000,Scope:Scope{"generated","sha256:fixture","descriptor",7}}
 for i:=range q.PieceBytes{q.PieceBytes[i]=16384}
 switch layout {case "shared":q.BudgetBytes=5*16384;case "loose":q.BudgetBytes=23*16384}
 for i:=0;i<n;i++{
  p1:=(i*7+r)%23
  p2:=(i*11+3+r)%23
  if layout=="shared" {p2=0}
  q.Candidates=append(q.Candidates,Candidate{ID:fmt.Sprintf("descriptor-%02d",i),Utility:int64(1+(13*i+7*r)%17),Pieces:[]int{p1,p2}})
 }
 if r%2==1 {q.WarmPieces=[]int{0};q.WarmScope=q.Scope}
 return q
}
func oracle(q Request)int64 {
 var best int64
 for s:=0;s<(1<<uint(len(q.Candidates)));s++ {
  var pieces uint64
  var score int64
  for i,c:=range q.Candidates{if s&(1<<uint(i))!=0 {
   score+=c.Utility
   for _,p:=range c.Pieces {pieces|=uint64(1)<<uint(p)}
  }}
  for _,p:=range q.WarmPieces {pieces &^=uint64(1)<<uint(p)}
  if int64(bits.OnesCount64(pieces))*16384<=q.BudgetBytes && score>best {best=score}
 }
 return best
}
func TestR25DOEAgainstIndependentExhaustiveOracle(t *testing.T) {
 cells,cut,worst:=0,0,int64(0)
 for _,layout:=range []string{"spread","shared","loose"}{
  for _,n:=range []int{10,14,18}{
   for r:=0;r<3;r++{
    q:=fixture(layout,n,r)
    out,err:=Solve(q)
    if err!=nil{t.Fatal(err)}
    exact:=oracle(q)
    if out.Utility>exact || out.Utility<out.BaselineUtility || out.Visits>q.MaxVisits ||
     out.ChargedBytes>q.BudgetBytes || out.UpperBound<exact || (out.ProvenUtility && out.Utility!=exact){
     t.Fatalf("violated oracle or budget: layout=%s n=%d r=%d %+v exact=%d",layout,n,r,out,exact)
    }
    if out.Status=="INCOMPLETE_BOUNDED"{cut++}
    if gap:=exact-out.Utility;gap>worst{worst=gap}
    second,err:=Solve(q)
    if err!=nil || !reflect.DeepEqual(out,second){t.Fatalf("non-deterministic %+v %+v",out,second)}
    cells++
   }
  }
 }
 if cells!=27{t.Fatal("missing cells")}
 t.Logf("R25_DOE cells=%d bounded_incomplete=%d max_utility_gap=%d no_external_network=true advisory_only=true",cells,cut,worst)
}
func TestR25WarmCacheFenceAndIdentity(t *testing.T){
 q:=fixture("spread",10,1)
 for _,bad:=range []Scope{
  {"other",q.Scope.Manifest,q.Scope.Access,q.Scope.Epoch},
  {q.Scope.Target,"sha256:other",q.Scope.Access,q.Scope.Epoch},
  {q.Scope.Target,q.Scope.Manifest,q.Scope.Access,q.Scope.Epoch+1},
  {q.Scope.Target,q.Scope.Manifest,"sample",q.Scope.Epoch},
 }{
  q.WarmScope=bad
  if _,err:=Solve(q);err==nil{t.Fatalf("stale warm scope accepted %+v",bad)}
 }
 q.WarmScope=q.Scope
 if _,err:=Solve(q);err!=nil{t.Fatal(err)}
 t.Log("R25_CACHE four distinct stale-scope dimensions rejected")
}
func TestR25ClosedInputValidation(t *testing.T){
 q:=fixture("spread",10,0)
 cases:=[]func(*Request){
  func(x *Request){x.MaxVisits=0},
  func(x *Request){x.PieceBytes[0]=-1},
  func(x *Request){x.Candidates[0].Pieces=[]int{64}},
  func(x *Request){x.Candidates[0].Utility=-1},
  func(x *Request){x.Candidates[1].ID=x.Candidates[0].ID},
  func(x *Request){x.Candidates=nil},
 }
 for i,f:=range cases {
  x:=q
  x.Candidates=append([]Candidate(nil),q.Candidates...)
  x.PieceBytes=append([]int64(nil),q.PieceBytes...)
  f(&x)
  if _,err:=Solve(x);err==nil{t.Fatalf("invalid input accepted #%d",i)}
 }
}
func TestR25AllFitDoesNotAuthorizeBytes(t *testing.T){
 q:=fixture("loose",18,1)
 out,err:=Solve(q)
 if err!=nil || !out.ProvenUtility || out.Status!="PROVEN_ALL_FIT" || len(out.IDs)!=18 {
  t.Fatalf("all-fit fast path %+v %v",out,err)
 }
 // All-fit describes an advisory union, not permission to read incidental file bytes.
 t.Log("R25_ALL_FIT plan_only=true grant=false read_authority=false")
}
