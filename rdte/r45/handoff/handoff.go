// Package handoff is an offline research bridge between a BCE read-only
// shortlist and BTSE's bounded, globally scoped piece-cost optimizer.
//
// It validates the infohash of returned raw metainfo and pins the supplied
// manifest digest, but DOES NOT independently prove the bencoded info field
// layout equals the adapter-returned PiecePlan. That last step requires an
// independently qualified native verifier with the HLIB trust chain.
// All results remain ADVISORY; no HTTP, provider, worker or peer calls here.
package handoff

import (
 "bytes"
 "context"
 "crypto/sha1"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "regexp"
 "strings"
 task "../../r26/task"
 selection "../../r40/selection"
 metainfo "../../r47/metainfo"
)
var ErrRefused=errors.New("R45 untrusted shortlist or missing pinned metadata")
const maxJSON=64<<10
var hash40=regexp.MustCompile("^[a-f0-9]{40}$")
type Candidate struct {
 InfoHash string `json:"info_hash"`
 Title string `json:"title"`
 Evidence string `json:"evidence"`
}
type Shortlist struct {
 Schema string `json:"schema"`
 Authority string `json:"authority"`
 Provenance string `json:"provenance"`
 SubmittedQuery string `json:"submitted_query"`
 Candidates []Candidate `json:"candidates"`
 ImplicitAcquisition bool `json:"implicit_acquisition"`
 AcquiredBytes int64 `json:"acquired_bytes"`
 ReviewRequired bool `json:"review_required"`
}
type Pinned struct {
 InfoRaw []byte
 Plan task.PiecePlan
 EvidenceID string
}
// The resolver is supplied by the owning independently qualified metadata
// service; it is not populated from client-provided BCE titles or metadata.
// In R45 tests the resolver is an explicit deterministic in-memory fixture.
type Resolver interface {
 ResolvePinned(context.Context,string)(Pinned,error)
}
type Request struct {
 ShortlistJSON []byte
 Subject string
 BudgetBytes int64
 MaxVisits int
}
type Result struct {
 Schema string
 Preview selection.Response
 HashPinnedTargets []string
 Binding string
 LayoutTrust string
 ReviewRequired bool
}
func parse(raw []byte)(Shortlist,error){
 if len(raw)==0||len(raw)>maxJSON{return Shortlist{},ErrRefused}
 var q Shortlist
 dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
 if err:=dec.Decode(&q);err!=nil{return Shortlist{},ErrRefused}
 var additional any
 if err:=dec.Decode(&additional);!errors.Is(err,io.EOF){return Shortlist{},ErrRefused}
 if q.Schema!="btse-shortlist-preview-v0"||q.Authority!="ADVISORY_ONLY"||
  q.Provenance!="BCE_READ_ONLY_RESULT"||!q.ReviewRequired||
  q.ImplicitAcquisition||q.AcquiredBytes!=0||
  len(q.Candidates)==0||len(q.Candidates)>8{return Shortlist{},ErrRefused}
 return q,nil
}
func Preview(ctx context.Context,q Request,resolver Resolver)(Result,error){
 if resolver==nil||q.Subject==""||len(q.Subject)>128||
  strings.IndexFunc(q.Subject,func(r rune)bool{return r<32})>=0||
  q.BudgetBytes<0||q.BudgetBytes>64<<20||
  q.MaxVisits<1||q.MaxVisits>1000000{return Result{},ErrRefused}
 list,err:=parse(q.ShortlistJSON)
 if err!=nil{return Result{},err}
 seen:=map[string]bool{}
 candidates:=make([]selection.Candidate,0,len(list.Candidates))
 hashes:=make([]string,0,len(list.Candidates))
 for _,c:=range list.Candidates{
  id:=strings.ToLower(c.InfoHash)
  if !hash40.MatchString(id)||seen[id]||
   c.Evidence!="CACHED_TITLE_AND_INFOHASH_UNVERIFIED"||
   len(c.Title)>160{return Result{},ErrRefused}
  seen[id]=true
  if err:=ctx.Err();err!=nil{return Result{},err}
  proof,err:=resolver.ResolvePinned(ctx,id)
  if err!=nil||len(proof.InfoRaw)==0||len(proof.InfoRaw)>2<<20||
   proof.EvidenceID==""||len(proof.EvidenceID)>128{return Result{},ErrRefused}
  h:=sha1.Sum(proof.InfoRaw)
  if hex.EncodeToString(h[:])!=id{return Result{},ErrRefused}
  digest:=sha256.Sum256(proof.InfoRaw)
  if proof.Plan.Scope.Target!=id||
   proof.Plan.Scope.Manifest!="sha256:"+hex.EncodeToString(digest[:])||
   proof.Plan.Scope.Subject!=q.Subject||
   proof.Plan.Scope.Access!="descriptor"||
   proof.Plan.Scope.Grant==""||proof.Plan.Scope.Epoch==0{
   return Result{},ErrRefused
  }
  // Source hash binding alone does not prove file/piece geometry.
  // Independently decode canonical BEP3 v1 info bytes and require exact
  // sizes, piece length and every piece SHA1 to match resolver's proposal.
  if err:=metainfo.VerifyPlan(proof.InfoRaw,proof.Plan);err!=nil{return Result{},ErrRefused}
  hashes=append(hashes,id)
  candidates=append(candidates,selection.Candidate{ID:id,Utility:1,Plan:proof.Plan})
 }
 preview,err:=selection.Solve(selection.Request{
  Candidates:candidates,BudgetBytes:q.BudgetBytes,MaxVisits:q.MaxVisits,
 })
 if err!=nil||preview.Authorization!="NONE_ADVISORY_ONLY"||
  preview.ImplicitAcquisition||preview.PayloadBytesRequested!=0{return Result{},ErrRefused}
 return Result{
  Schema:"btse-bce-pinned-cost-handoff-v0",Preview:preview,HashPinnedTargets:hashes,
  Binding:"BCE_INFOHASH_PINNED_TO_CANONICAL_V1_INFO_AND_SHA256_MANIFEST",
  LayoutTrust:"CANONICAL_BENCODE_V1_LAYOUT_INDEPENDENTLY_PARSED_AND_EXACT_MATCH",
  ReviewRequired:true,
 },nil
}
