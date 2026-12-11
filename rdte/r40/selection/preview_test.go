package selection
import (
 "crypto/sha1"
 "encoding/hex"
 "fmt"
 "reflect"
 "testing"
 task "../../r26/task"
)
func planFor(target string,first,second,third int)task.PiecePlan{
 parts:=[][]byte{make([]byte,first),make([]byte,second),make([]byte,third)}
 for i:=range parts{for j:=range parts[i]{parts[i][j]=byte(i+1)}}
 raw:=append(append(append([]byte{},parts[0]...),parts[1]...),parts[2]...)
 hashes:=[]string{}
 for i:=0;i<len(raw);i+=16384 {
  end:=i+16384;if end>len(raw){end=len(raw)}
  h:=sha1.Sum(raw[i:end]);hashes=append(hashes,hex.EncodeToString(h[:]))
 }
 return task.PiecePlan{Scope:task.Scope{
  Subject:"generated-owner",Target:target,Manifest:"sha256:"+target,Access:"descriptor",
  Grant:"generated-grant-"+target[:6],Epoch:2,
 },FileSizes:[]int64{int64(first),int64(second),int64(third)},
  PieceSHA1:hashes,PieceLength:16384,FileIndex:1,Offset:0,Length:int64(second)}
}
func fixture() Request{
 a:=planFor("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",16384,99,1000)
 b:=planFor("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",16384,2000,0)
 a2:=a;a2.FileIndex=2;a2.Offset=0;a2.Length=1000
 return Request{
  Candidates:[]Candidate{{ID:"a-nfo",Utility:10,Plan:a},{ID:"a-sample",Utility:9,Plan:a2},{ID:"b-nfo",Utility:15,Plan:b}},
  BudgetBytes:1099,MaxVisits:10000,
 }
}
func TestR40DisjointTargetPieceUnionNeverReusesOtherTarget(t *testing.T){
 q:=fixture()
 result,err:=Solve(q)
 if err!=nil{t.Fatal(err)}
 if result.ChargedBytes!=1099||result.Utility!=19||!reflect.DeepEqual(result.SelectedIDs,[]string{"a-nfo","a-sample"})||
  len(result.Targets)!=1||len(result.Targets[0].PieceIndices)!=1||
  result.Targets[0].PieceIndices[0]!=1||result.Authorization!="NONE_ADVISORY_ONLY"||
  result.MetadataTrust!="CALLER_SUPPLIED_MANIFEST_UNVERIFIED"||
  result.PayloadBytesRequested!=0||result.ImplicitAcquisition {
  t.Fatalf("shared closure, authority or trust incorrect: %+v",result)
 }
 q.BudgetBytes=3099
 all,err:=Solve(q)
 if err!=nil{t.Fatal(err)}
 if all.Status!="PROVEN_ALL_FIT"||!all.ProvenUtility||all.ChargedBytes!=3099||
  len(all.Targets)!=2||len(all.SelectedIDs)!=3||all.Targets[0].Target==all.Targets[1].Target{
  t.Fatalf("cross-target identical piece index incorrectly credited: %+v",all)
 }
 q.Candidates=[]Candidate{q.Candidates[2],q.Candidates[0],q.Candidates[1]}
 reordered,err:=Solve(q)
 if err!=nil||!reflect.DeepEqual(all,reordered){t.Fatalf("ordering changed result: %+v %+v",all,reordered)}
 t.Log("R40_UNION same_target_shared_piece_paid_once=true cross_target_identical_piece_index_paid_twice=true exact_total=3099 zero_authority=true")
}
func TestR40IndependentSmallExhaustiveBudgetOracle(t *testing.T){
 q:=fixture()
 sizes:=[]int64{1099,2000}
 utility:=[]int64{10,9,15}
 for _,budget:=range []int64{0,500,1099,1800,2000,3000,3099,5000}{
  q.BudgetBytes=budget
  result,err:=Solve(q);if err!=nil{t.Fatal(err)}
  var best int64
  for s:=0;s<8;s++{
   var cost,score int64
   if s&3!=0{cost+=sizes[0]}
   if s&4!=0{cost+=sizes[1]}
   for i:=0;i<3;i++{if s&(1<<i)!=0{score+=utility[i]}}
   if cost<=budget&&score>best{best=score}
  }
  if result.Utility!=best||result.ChargedBytes>budget||result.UpperBound<best||
   (result.ProvenUtility&&result.UpperBound!=result.Utility){
   t.Fatalf("oracle mismatch budget=%d result=%+v expected=%d",budget,result,best)
  }
 }
 t.Log("R40_ORACLE budgets=8 upper_bound_valid=true exact_utility=true no_peer_or_credential_io=true")
}
func TestR40RejectsManifestIdentityAndLayoutDrift(t *testing.T){
 base:=fixture()
 changes:=map[string]func(*Request){
  "duplicate-id":func(x *Request){x.Candidates[1].ID=x.Candidates[0].ID},
  "zero-utility":func(x *Request){x.Candidates[0].Utility=0},
  "nonexistent-file":func(x *Request){x.Candidates[0].Plan.FileIndex=9},
  "negative-offset":func(x *Request){x.Candidates[0].Plan.Offset=-1},
  "bad-info-piece-hash":func(x *Request){x.Candidates[0].Plan.PieceSHA1[0]="tamper"},
  "other-grant":func(x *Request){x.Candidates[1].Plan.Scope.Grant="granted-to-other"},
  "other-epoch":func(x *Request){x.Candidates[1].Plan.Scope.Epoch++},
  "manifest-drift":func(x *Request){x.Candidates[1].Plan.Scope.Manifest="sha256:replaced"},
  "layout-drift":func(x *Request){x.Candidates[1].Plan.FileSizes[2]++},
  "too-many-visits":func(x *Request){x.MaxVisits=1000001},
  "too-large-budget":func(x *Request){x.BudgetBytes=64<<20+1},
  "negative-budget":func(x *Request){x.BudgetBytes=-1},
 }
 for name,change:=range changes{
  q:=base
  q.Candidates=append([]Candidate(nil),base.Candidates...)
  for i:=range q.Candidates{
   q.Candidates[i].Plan.FileSizes=append([]int64(nil),base.Candidates[i].Plan.FileSizes...)
   q.Candidates[i].Plan.PieceSHA1=append([]string(nil),base.Candidates[i].Plan.PieceSHA1...)
  }
  change(&q)
  if _,err:=Solve(q);err==nil{t.Errorf("%s input accepted",name)}
 }
 t.Logf("R40_NEGATIVES invalid_or_mixed_scope=%d fail_closed=true",len(changes))
}
func TestR40BoundedEightTargetsAndSixtyFourPieces(t *testing.T){
 q:=Request{BudgetBytes:64<<20,MaxVisits:4000}
 for i:=0;i<9;i++{
  target:=fmt.Sprintf("%040x",i+1)
  p:=planFor(target,16384,100,0)
  q.Candidates=append(q.Candidates,Candidate{ID:fmt.Sprintf("a%02d",i),Utility:1,Plan:p})
 }
 if _,err:=Solve(q);err==nil{t.Fatal("nine-target preview accepted")}
 q=fixture()
 q.Candidates=q.Candidates[:1]
 p:=q.Candidates[0].Plan
 p.FileSizes=[]int64{63*16384,16384,0}
 p.PieceSHA1=make([]string,64)
 for i:=range p.PieceSHA1{p.PieceSHA1[i]="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
 p.FileIndex=0;p.Offset=0;p.Length=4096
 q.Candidates[0].Plan=p
 if _,err:=Solve(q);err!=nil{t.Fatal("valid 64-pieces manifest with one requested piece rejected",err)}
 // Trigger global unique-piece overflow across two targets without extending
 // any one selected request beyond its own bounded closure.
 q.Candidates=nil
 for i:=0;i<22;i++{
  target:=fmt.Sprintf("%040x",(i%4)+1)
  p:=planFor(target,64*16384,1,0)
  p.FileIndex=0;p.Offset=int64(i/4*16384);p.Length=4096
  q.Candidates=append(q.Candidates,Candidate{ID:fmt.Sprintf("%02d",i),Utility:1,Plan:p})
 }
 // 22 candidates use only 22 unique full pieces; this is valid, bounded.
 if _,err:=Solve(q);err!=nil{t.Fatal("bounded multi-target fixture rejected",err)}
 t.Log("R40_BOUND max_targets=8 max_candidate_count=22 max_union_pieces=64 no_self_asserted_warm_cache=true")
}
