// R27 research: compose the existing durable task journal with an independently
// verified piece-closure reader. This is a generated-fixture in-process executor,
// NOT a real peer transport, HLIB credential verifier or hard wire-byte meter.
package task

import (
 "context"
 "crypto/sha1"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
)
var (
 ErrPlan=errors.New("R27 unverified plan or hard budget")
 ErrPiece=errors.New("R27 piece integrity, short read, or resource failure")
)
type PiecePlan struct {
 Scope Scope
 FileIndex int
 FileSizes []int64
 PieceLength int64
 PieceSHA1 []string
 Offset int64
 Length int64
}
type PieceReceipt struct {
 RequestID string
 Target string
 Manifest string
 Epoch uint64
 FileIndex int
 Offset int64
 Length int64
 SelectedPieces []int
 VerifiedPieceBytes int64
 FileSHA256 string
 VerifiedRangeOnly bool
 CompleteTorrent bool
}
type Admission interface { Check(context.Context,Spec)error }
type PieceTask struct {
 Store TaskJournal
 Admit Admission
}
type pieceCell struct { index int; size int64 }
func expectedSHA(p PiecePlan)string{
 raw,_:=json.Marshal(p);h:=sha256.Sum256(raw);return hex.EncodeToString(h[:])
}
func planPieces(p PiecePlan)([]pieceCell,int64,int64,int64,error){
 if !valid(p.Scope) || len(p.FileSizes)==0 || len(p.FileSizes)>128 ||
  p.FileIndex<0||p.FileIndex>=len(p.FileSizes) ||
  p.PieceLength<4096||p.PieceLength>1<<20 || p.Length<1||p.Length>4096 || p.Offset<0 {
  return nil,0,0,0,ErrPlan
 }
 var offset,total int64
 for i,n:=range p.FileSizes{
  if n<0||n>64<<20||total+n>128<<20{return nil,0,0,0,ErrPlan}
  if i<p.FileIndex {offset+=n};total+=n
 }
 if p.Offset>p.FileSizes[p.FileIndex]||p.Length>p.FileSizes[p.FileIndex]-p.Offset{return nil,0,0,0,ErrPlan}
 start:=offset+p.Offset;end:=start+p.Length
 expectedCount:=(total+p.PieceLength-1)/p.PieceLength
 if expectedCount<=0||expectedCount>32768||int64(len(p.PieceSHA1))!=expectedCount{return nil,0,0,0,ErrPlan}
 pieces:=make([]pieceCell,0,4)
 var closure int64
 for i:=start/p.PieceLength;i<=(end-1)/p.PieceLength;i++{
  expected:=p.PieceSHA1[i]
  if len(expected)!=40{ return nil,0,0,0,ErrPlan }
  if _,err:=hex.DecodeString(expected);err!=nil{return nil,0,0,0,ErrPlan}
  size:=p.PieceLength
  if left:=total-i*p.PieceLength;left<size{size=left}
  if size<=0{return nil,0,0,0,ErrPlan}
  pieces=append(pieces,pieceCell{int(i),size});closure+=size
 }
 return pieces,start,end,closure,nil
}
func(t *PieceTask)check(ctx context.Context,spec Spec,p PiecePlan)([]pieceCell,int64,int64,int64,error){
 if t==nil||t.Store==nil||t.Admit==nil||spec.Scope!=p.Scope||spec.PlanHash!=expectedSHA(p) {
  return nil,0,0,0,ErrPlan
 }
 selected,start,end,closure,err:=planPieces(p)
 if err!=nil||closure>spec.HardBytes||spec.HardBytes<=0{return nil,0,0,0,ErrPlan}
 if err=t.Admit.Check(ctx,spec);err!=nil{return nil,0,0,0,ErrAuthority}
 return selected,start,end,closure,nil
}
// Prepare is a durable QUEUED proposal only. The admission adapter is externally
// owned and must never manufacture HLIB grants from input provided by a client.
func(t *PieceTask)Prepare(ctx context.Context,spec Spec,p PiecePlan)(Record,error){
 if _,_,_,_,err:=t.check(ctx,spec,p);err!=nil{return Record{},err}
 if err:=t.Store.Grant(spec.Scope);err!=nil{return Record{},err}
 return t.Store.Submit(spec)
}
// Acquire reads complete piece closures, independently verifies their SHA-1
// against the pinned manifest, and returns ONLY the explicitly requested range.
// ReaderAt is a test resource; actual network wire bytes are not measured here.
func(t *PieceTask)Acquire(ctx context.Context,spec Spec,p PiecePlan,reader io.ReaderAt)([]byte,PieceReceipt,error){
 selected,start,end,closure,err:=t.check(ctx,spec,p)
 if err!=nil{return nil,PieceReceipt{},err}
 if reader==nil{return nil,PieceReceipt{},ErrPiece}
 if _,err=t.Store.Status(spec);err!=nil{return nil,PieceReceipt{},err}
 attempt,err:=t.Store.Claim(spec)
 if err!=nil{return nil,PieceReceipt{},err}
 wanted:=make([]byte,p.Length)
 written:=int64(0);readBytes:=int64(0)
 for _,piece:=range selected {
  if err:=ctx.Err();err!=nil{return nil,PieceReceipt{},err}
  pieceStart:=int64(piece.index)*p.PieceLength
  b:=make([]byte,piece.size)
  n,e:=reader.ReadAt(b,pieceStart)
  if e!=nil && !errors.Is(e,io.EOF){return nil,PieceReceipt{},ErrPiece}
  if int64(n)!=piece.size{return nil,PieceReceipt{},ErrPiece}
  readBytes+=int64(n)
  digest:=sha1.Sum(b)
  if hex.EncodeToString(digest[:])!=p.PieceSHA1[piece.index]{return nil,PieceReceipt{},ErrPiece}
  lo:=start
  if lo<pieceStart{lo=pieceStart}
  hi:=end
  if lim:=pieceStart+piece.size;hi>lim{hi=lim}
  if hi>lo{
   written+=int64(copy(wanted[lo-start:hi-start],b[lo-pieceStart:hi-pieceStart]))
  }
 }
 if written!=p.Length||readBytes!=closure{return nil,PieceReceipt{},fmt.Errorf("%w: incomplete closure",ErrPiece)}
 // Revalidate after an in-flight revocation. No caller receives the bytes if
 // the journal state changed or the external admission has become invalid.
 if err=t.Admit.Check(ctx,spec);err!=nil{return nil,PieceReceipt{},ErrAuthority}
 if err=t.Store.Finish(spec,attempt,wanted,readBytes);err!=nil{return nil,PieceReceipt{},err}
 if _,err=t.Store.Status(spec);err!=nil{return nil,PieceReceipt{},err}
 hash:=sha256.Sum256(wanted)
 indices:=make([]int,0,len(selected));for _,c:=range selected{indices=append(indices,c.index)}
 return wanted,PieceReceipt{
  RequestID:spec.RequestID,Target:p.Scope.Target,Manifest:p.Scope.Manifest,
  Epoch:p.Scope.Epoch,FileIndex:p.FileIndex,Offset:p.Offset,Length:p.Length,
  SelectedPieces:indices,VerifiedPieceBytes:readBytes,
  FileSHA256:hex.EncodeToString(hash[:]),VerifiedRangeOnly:true,CompleteTorrent:false,
 },nil
}
