// Package selection composes the R25 bounded union optimizer with the R27
// exact full-piece closure calculator. This is purely an ADVISORY research
// contract: caller-supplied metainfo is NOT independently authenticated, even
// when it contains plausible hashes; no acquisition permission is issued.
package selection
import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "sort"
 task "../../r26/task"
 planner "../../r25/planner"
)
var ErrInvalid=errors.New("R40 invalid or mixed-scope advisory proposal")
type Candidate struct {
 ID string
 Utility int64
 Plan task.PiecePlan
}
type Request struct {
 Candidates []Candidate
 BudgetBytes int64
 MaxVisits int
}
type TargetProjection struct {
 Target string
 Manifest string
 Access string
 Epoch uint64
 SelectedIDs []string
 PieceIndices []int
 VerifiedPieceClosureBytes int64
}
type Response struct {
 SelectedIDs []string
 Targets []TargetProjection
 ChargedBytes int64
 Utility int64
 UpperBound int64
 ProvenUtility bool
 Status string
 MetadataTrust string
 Authorization string
 PayloadBytesRequested int64
 ImplicitAcquisition bool
}
func shape(p task.PiecePlan)string{
 payload,_:=json.Marshal(struct{FileSizes []int64;PieceLength int64;PieceSHA1 []string}{
  p.FileSizes,p.PieceLength,p.PieceSHA1,
 })
 h:=sha256.Sum256(payload)
 return hex.EncodeToString(h[:])
}
func scopeID(s task.Scope)string{b,_:=json.Marshal(s);return string(b)}
func Solve(q Request)(Response,error){
 if len(q.Candidates)==0||len(q.Candidates)>22||q.BudgetBytes<0||
  q.BudgetBytes>64<<20||q.MaxVisits<1||q.MaxVisits>1000000{return Response{},ErrInvalid}
 items:=append([]Candidate(nil),q.Candidates...)
 sort.Slice(items,func(i,j int)bool{return items[i].ID<items[j].ID})
 seenID:=map[string]bool{}
 targetScope:=map[string]string{}
 layout:=map[string]string{}
 pieces:=map[string]int{}
 lengths:=[]int64{}
 descriptors:=make([]planner.Candidate,0,len(items))
 perItem:=map[string]struct{Scope task.Scope;PieceIndices []int;Bytes int64}{}
 for _,candidate:=range items{
  if candidate.ID==""||len(candidate.ID)>80||candidate.Utility<=0||
   candidate.Utility>1000000||seenID[candidate.ID]{return Response{},ErrInvalid}
  seenID[candidate.ID]=true
  p:=candidate.Plan
  scope:=scopeID(p.Scope)
  if p.Scope.Subject==""||p.Scope.Grant==""||p.Scope.Target==""||
   p.Scope.Manifest==""||p.Scope.Epoch==0{return Response{},ErrInvalid}
  // A single target can have exactly one frozen manifest/access/grant/epoch
  // in this preview. A caller must reconcile drift before cost composition.
  if previous,exists:=targetScope[p.Scope.Target];exists&&previous!=scope{return Response{},ErrInvalid}
  targetScope[p.Scope.Target]=scope
  if len(targetScope)>8{return Response{},ErrInvalid}
  fp:=shape(p)
  if previous,exists:=layout[scope];exists&&previous!=fp{return Response{},ErrInvalid}
  layout[scope]=fp
  ids,sizes,err:=task.AdvisoryPieceClosure(p)
  if err!=nil||len(ids)!=len(sizes)||len(ids)==0{return Response{},ErrInvalid}
  for _,h:=range p.PieceSHA1{
   if len(h)!=40 {return Response{},ErrInvalid}
   if _,err:=hex.DecodeString(h);err!=nil{return Response{},ErrInvalid}
  }
  selected:=make([]int,0,len(ids))
  var candidateBytes int64
  for i,piece:=range ids{
   key:=fmt.Sprintf("%s|%d",scope,piece)
   index,exists:=pieces[key]
   if !exists{
    index=len(lengths)
    if index>=64{return Response{},ErrInvalid}
    pieces[key]=index;lengths=append(lengths,sizes[i])
   }else if lengths[index]!=sizes[i]{return Response{},ErrInvalid}
   selected=append(selected,index)
   candidateBytes+=sizes[i]
  }
  descriptors=append(descriptors,planner.Candidate{ID:candidate.ID,Utility:candidate.Utility,Pieces:selected})
  perItem[candidate.ID]=struct{Scope task.Scope;PieceIndices []int;Bytes int64}{
   Scope:p.Scope,PieceIndices:ids,Bytes:candidateBytes,
  }
 }
 // No warm cache: a caller cannot self-assert that another subject/epoch has
 // paid for pieces, nor can a preview turn cached bytes into retrieval authority.
 result,err:=planner.Solve(planner.Request{
  Scope:planner.Scope{Target:"R40_GENERATED_ADVISORY_ONLY",Manifest:"NOT_METADATA_PROOF",Access:"NONE",Epoch:1},
  Candidates:descriptors,PieceBytes:lengths,BudgetBytes:q.BudgetBytes,MaxVisits:q.MaxVisits,
 })
 if err!=nil{return Response{},ErrInvalid}
 groups:=map[string]*TargetProjection{}
 groupPieces:=map[string]map[int]int64{}
 for _,id:=range result.IDs{
  item:=perItem[id];scope:=scopeID(item.Scope)
  if _,ok:=groups[scope];!ok{
   groups[scope]=&TargetProjection{Target:item.Scope.Target,Manifest:item.Scope.Manifest,
    Access:item.Scope.Access,Epoch:item.Scope.Epoch,SelectedIDs:[]string{},PieceIndices:[]int{}}
   groupPieces[scope]=map[int]int64{}
  }
  group:=groups[scope]
  group.SelectedIDs=append(group.SelectedIDs,id)
  // Reconstitute exact per-group piece sizes from candidate closure; the
  // global optimizer ensures equality for repeated same-scope piece keys.
  for _,piece:=range item.PieceIndices{
   index:=pieces[fmt.Sprintf("%s|%d",scope,piece)]
   groupPieces[scope][piece]=lengths[index]
  }
 }
 projected:=make([]TargetProjection,0,len(groups))
 var summed int64
 for key,g:=range groups{
  for idx,size:=range groupPieces[key]{g.PieceIndices=append(g.PieceIndices,idx);g.VerifiedPieceClosureBytes+=size}
  sort.Ints(g.PieceIndices)
  summed+=g.VerifiedPieceClosureBytes
  projected=append(projected,*g)
 }
 sort.Slice(projected,func(i,j int)bool{return projected[i].Target<projected[j].Target})
 if summed!=result.ChargedBytes||summed>q.BudgetBytes{return Response{},ErrInvalid}
 return Response{
  SelectedIDs:result.IDs,Targets:projected,ChargedBytes:summed,Utility:result.Utility,
  UpperBound:result.UpperBound,ProvenUtility:result.ProvenUtility,Status:result.Status,
  MetadataTrust:"CALLER_SUPPLIED_MANIFEST_UNVERIFIED",
  Authorization:"NONE_ADVISORY_ONLY",PayloadBytesRequested:0,ImplicitAcquisition:false,
 },nil
}
