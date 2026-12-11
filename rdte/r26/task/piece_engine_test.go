package task

import (
 "bytes"
 "context"
 "crypto/sha1"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "io"
 "sync/atomic"
 "testing"
)
type fixtureAdmission struct { expected Scope; denied atomic.Bool }
func(a *fixtureAdmission)Check(_ context.Context,s Spec)error{
 if a.denied.Load()||s.Scope!=a.expected{return ErrAuthority};return nil
}
type measuredReader struct{ data []byte;calls int;bytes int;hook func() }
func(m *measuredReader)ReadAt(b []byte,off int64)(int,error){
 m.calls++
 if m.hook!=nil{m.hook()}
 if off<0||off>=int64(len(m.data)){return 0,io.EOF}
 n:=copy(b,m.data[off:]);m.bytes+=n
 if n<len(b){return n,io.EOF};return n,nil
}
func fixturePlan() (PiecePlan,[]byte,[]byte) {
 nfo:=[]byte("Title: Generated nature study\nAudio: English\n")
 if len(nfo)>4096{panic("invalid fixture")}
 primary:=bytes.Repeat([]byte{0x41},2<<20)
 sample:=bytes.Repeat([]byte{0x53},8044)
 raw:=append(append(append([]byte{},primary...),nfo...),sample...)
 hashes:=[]string{}
 for i:=0;i<len(raw);i+=16384 {
  end:=i+16384;if end>len(raw){end=len(raw)}
  h:=sha1.Sum(raw[i:end]);hashes=append(hashes,hex.EncodeToString(h[:]))
 }
 p:=PiecePlan{
  Scope:Scope{Subject:"fixture-user",Target:"fixture-torrent",Manifest:"sha256:generated-info",Access:"descriptor",Grant:"fixture-authority",Epoch:1},
  FileIndex:1,FileSizes:[]int64{int64(len(primary)),int64(len(nfo)),int64(len(sample))},
  PieceLength:16384,PieceSHA1:hashes,Offset:0,Length:int64(len(nfo)),
 }
 return p,raw,nfo
}
func specForPiece(p PiecePlan,budget int64,id string) Spec{
 return Spec{Scope:p.Scope,RequestID:id,PlanHash:expectedSHA(p),HardBytes:budget}
}
func TestR27NativeShapeOnlyVerifiedClosureAndReplay(t *testing.T){
 p,raw,nfo:=fixturePlan()
 st,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)}
 gate:=&fixtureAdmission{expected:p.Scope};engine:=PieceTask{Store:st,Admit:gate}
 r:=&measuredReader{data:raw}
 spec:=specForPiece(p,16384,"descriptor-01")
 queued,err:=engine.Prepare(context.Background(),spec,p)
 if err!=nil||queued.State!="QUEUED"||r.calls!=0{t.Fatalf("prepare acquired bytes: %+v %v",queued,err)}
 payload,receipt,err:=engine.Acquire(context.Background(),spec,p,r)
 if err!=nil{t.Fatal(err)}
 if !bytes.Equal(payload,nfo)||r.calls!=1||r.bytes!=len(nfo)+8044||receipt.VerifiedPieceBytes!=int64(r.bytes)||
  receipt.CompleteTorrent||!receipt.VerifiedRangeOnly||len(receipt.SelectedPieces)!=1||receipt.SelectedPieces[0]!=128{
  t.Fatalf("unexpected piece closure %+v calls=%d bytes=%d payload=%d",receipt,r.calls,r.bytes,len(payload))
 }
 sum:=sha256.Sum256(nfo)
 if receipt.FileSHA256!=hex.EncodeToString(sum[:]){t.Fatal("range digest mismatch")}
 readback,err:=st.Status(spec)
 if err!=nil||readback.State!="VERIFIED"||readback.ChargedBytes!=int64(r.bytes){t.Fatalf("durable proof %+v %v",readback,err)}
 if replay,err:=engine.Prepare(context.Background(),spec,p);err!=nil||replay.State!="VERIFIED"||r.calls!=1{
  t.Fatalf("replay attempted another read %+v %v",replay,err)
 }
 if _,_,err:=engine.Acquire(context.Background(),spec,p,r);!errors.Is(err,ErrState){t.Fatalf("already terminal task executed twice %v",err)}
 newer:=p.Scope;newer.Epoch=2;newer.Grant="fixture-next-epoch"
 if err=st.Grant(newer);err!=nil{t.Fatal(err)}
 if _,err=st.Status(spec);!errors.Is(err,ErrAuthority){t.Fatalf("old verified digest still readable %v",err)}
 t.Logf("R27_PIECE payload=%d verified_piece_bytes=%d verified_pieces=1 total_torrent=%d implicit_reads=0 replay_reads=0 incidental_sample_not_released=true",len(payload),r.bytes,len(raw))
}
func TestR27FailClosedBeforeRead(t *testing.T){
 p,raw,_:=fixturePlan()
 st,_:=Open(t.TempDir());admit:=&fixtureAdmission{expected:p.Scope}
 engine:=PieceTask{Store:st,Admit:admit}
 reader:=&measuredReader{data:raw}
 wrong:=specForPiece(p,int64(len(raw)%int(p.PieceLength))-1,"too-small")
 if _,err:=engine.Prepare(context.Background(),wrong,p);!errors.Is(err,ErrPlan){t.Fatalf("underbudget accepted %v",err)}
 if reader.calls!=0{t.Fatal("underbudget read")}
 good:=specForPiece(p,8133,"correct")
 admit.denied.Store(true)
 if _,err:=engine.Prepare(context.Background(),good,p);!errors.Is(err,ErrAuthority){t.Fatal("admission refusal not enforced",err)}
 admit.denied.Store(false)
 stale:=p;stale.Scope.Epoch=2
 if _,err:=engine.Prepare(context.Background(),good,stale);!errors.Is(err,ErrPlan){t.Fatal("stale epoch/manifest admitted",err)}
 corrupt:=p;corrupt.PieceSHA1[128]="zero"
 if _,err:=engine.Prepare(context.Background(),good,corrupt);!errors.Is(err,ErrPlan){t.Fatal("invalid hex accepted",err)}
 mismatch:=p;mismatch.FileIndex=0
 if _,err:=engine.Prepare(context.Background(),good,mismatch);!errors.Is(err,ErrPlan){t.Fatal("wrong file accepted",err)}
 noauth:=PieceTask{Store:st}
 if _,err:=noauth.Prepare(context.Background(),good,p);!errors.Is(err,ErrPlan){t.Fatal("nil admission fail-opened",err)}
 if reader.calls!=0{t.Fatal("invalid inputs fetched bytes")}
 t.Log("R27_NEGATIVE underbudget_stale_identity_wrong_scope_unverified_manifest_no_admission_all_zero_reads=true")
}
func TestR27CorruptionAndCrashStayUnknown(t *testing.T){
 p,raw,_:=fixturePlan()
 st,_:=Open(t.TempDir());engine:=PieceTask{Store:st,Admit:&fixtureAdmission{expected:p.Scope}}
 spec:=specForPiece(p,16384,"corrupt")
 if _,err:=engine.Prepare(context.Background(),spec,p);err!=nil{t.Fatal(err)}
 damaged:=append([]byte(nil),raw...);damaged[len(damaged)-1]^=1
 r:=&measuredReader{data:damaged}
 if data,_,err:=engine.Acquire(context.Background(),spec,p,r);!errors.Is(err,ErrPiece)||len(data)!=0 {
  t.Fatalf("corrupted piece released or accepted: %v %d",err,len(data))
 }
 if err:=st.RecoverExclusive();err!=nil{t.Fatal(err)}
 state,err:=st.Status(spec)
 if err!=nil||state.State!="UNKNOWN"{t.Fatalf("corruption must not auto retry: %+v %v",state,err)}
 if _,_,err:=engine.Acquire(context.Background(),spec,p,&measuredReader{data:raw});!errors.Is(err,ErrState){
  t.Fatal("unknown was silently retried",err)
 }
 t.Log("R27_CORRUPTION invalid_piece_sha1_did_not_return_bytes=true unknown_not_retried=true")
}
func TestR27RevocationDuringReadSuppressesDelivery(t *testing.T){
 p,raw,_:=fixturePlan()
 st,_:=Open(t.TempDir());gate:=&fixtureAdmission{expected:p.Scope}
 engine:=PieceTask{Store:st,Admit:gate}
 spec:=specForPiece(p,16384,"revoke-during-read")
 if _,err:=engine.Prepare(context.Background(),spec,p);err!=nil{t.Fatal(err)}
 reader:=&measuredReader{data:raw,hook:func(){
  newer:=p.Scope;newer.Epoch=2;newer.Grant="fixture-rotated"
  if err:=st.Grant(newer);err!=nil{panic(err)}
 }}
 data,_,err:=engine.Acquire(context.Background(),spec,p,reader)
 if err==nil||len(data)>0{t.Fatalf("revoked task returned data %v %d",err,len(data))}
 gate.denied.Store(true)
 if _,err:=st.Status(spec);!errors.Is(err,ErrAuthority){t.Fatalf("stale status accepted %v",err)}
 t.Log("R27_REVOKE grant_rotated_during_resource_read=true no_data_returned=true")
}
