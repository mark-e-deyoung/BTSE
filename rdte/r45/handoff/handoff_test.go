package handoff
import(
 "bytes"
 "sort"
 "context"
 "crypto/sha1"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "reflect"
 "strings"
 "testing"
 task "../../r26/task"
)
type generatedResolver struct{
 observed []string
 items map[string]Pinned
 fail bool
}
func(g *generatedResolver)ResolvePinned(_ context.Context,id string)(Pinned,error){
 g.observed=append(g.observed,id)
 if g.fail{return Pinned{},errors.New("fixture resolver unavailable")}
 p,ok:=g.items[id]
 if !ok{return Pinned{},errors.New("fixture target absent")}
 return p,nil
}
// Canonical real BEP3 v1 info dict; no user or provider metadata.
func bencodeFixture(v any)[]byte{
 var buf bytes.Buffer
 var encode func(any)
 encode=func(x any){
  switch n:=x.(type){
  case int64:fmt.Fprintf(&buf,"i%de",n)
  case []byte:fmt.Fprintf(&buf,"%d:",len(n));buf.Write(n)
  case string:encode([]byte(n))
  case []any:
   buf.WriteByte('l');for _,item:=range n{encode(item)};buf.WriteByte('e')
  case map[string]any:
   buf.WriteByte('d');keys:=make([]string,0,len(n))
   for k:=range n{keys=append(keys,k)}
   sort.Strings(keys)
   for _,k:=range keys{encode(k);encode(n[k])}
   buf.WriteByte('e')
  default:panic("unrecognized generated-fixture node")
  }
 }
 encode(v);return buf.Bytes()
}
func rawFixture(name string)(string,Pinned){
 data:=make([]byte,4096+99)
 for i:=range data{data[i]=byte(i%251)}
 a:=sha1.Sum(data[:4096]);b:=sha1.Sum(data[4096:])
 rawPieces:=append(append([]byte{},a[:]...),b[:]...)
 info:=bencodeFixture(map[string]any{
  "files":[]any{
   map[string]any{"length":int64(4096),"path":[]any{"primary.bin"}},
   map[string]any{"length":int64(99),"path":[]any{"description.nfo"}},
  },
  "name":name,
  "piece length":int64(4096),
  "pieces":rawPieces,
 })
 h:=sha1.Sum(info);id:=hex.EncodeToString(h[:])
 digest:=sha256.Sum256(info)
 plan:=task.PiecePlan{Scope:task.Scope{
  Subject:"generated-bce-operator",Target:id,Manifest:"sha256:"+hex.EncodeToString(digest[:]),
  Access:"descriptor",Grant:"generated-grant-01",Epoch:7,
 },FileSizes:[]int64{4096,99},PieceLength:4096,
 PieceSHA1:[]string{hex.EncodeToString(a[:]),hex.EncodeToString(b[:])},
 FileIndex:1,Offset:0,Length:99}
 return id,Pinned{InfoRaw:info,Plan:plan,EvidenceID:"synthetic-resolver-evidence"}
}
func shortlist(items []Candidate)[]byte{
 raw,_:=json.Marshal(Shortlist{
  Schema:"btse-shortlist-preview-v0",Authority:"ADVISORY_ONLY",
  Provenance:"BCE_READ_ONLY_RESULT",SubmittedQuery:"generated search",
  Candidates:items,ReviewRequired:true,AcquiredBytes:0,ImplicitAcquisition:false,
 })
 return raw
}
func fixture()(Request,*generatedResolver){
 a,pa:=rawFixture("nfo-a")
 b,pb:=rawFixture("nfo-b")
 cands:=[]Candidate{
  {InfoHash:a,Title:"<img src=x onerror=alert(1)>",Evidence:"CACHED_TITLE_AND_INFOHASH_UNVERIFIED"},
  {InfoHash:b,Title:"GEN NFO B",Evidence:"CACHED_TITLE_AND_INFOHASH_UNVERIFIED"},
 }
 return Request{ShortlistJSON:shortlist(cands),Subject:"generated-bce-operator",
  BudgetBytes:198,MaxVisits:10000},&generatedResolver{items:map[string]Pinned{a:pa,b:pb}}
}
func TestR45BCEReadOnlyShortlistToHashPinnedCostReview(t *testing.T){
 q,resolver:=fixture()
 result,err:=Preview(context.Background(),q,resolver)
 if err!=nil{t.Fatal(err)}
 if result.Schema!="btse-bce-pinned-cost-handoff-v0"||
  result.Preview.ChargedBytes!=198||result.Preview.Utility!=2||
  len(result.Preview.Targets)!=2||
  !result.ReviewRequired||
  result.Preview.MetadataTrust!="CALLER_SUPPLIED_MANIFEST_UNVERIFIED"||
  result.LayoutTrust!="CANONICAL_BENCODE_V1_LAYOUT_INDEPENDENTLY_PARSED_AND_EXACT_MATCH"||
  result.Preview.Authorization!="NONE_ADVISORY_ONLY"||
  result.Preview.PayloadBytesRequested!=0||result.Preview.ImplicitAcquisition{
  t.Fatalf("untrusted shortlist or cost promotion %+v",result)
 }
 encoded,_:=json.Marshal(result)
 if strings.Contains(string(encoded),"onerror")||strings.Contains(string(encoded),"generated-grant-01")||
  strings.Contains(string(encoded),"generated-bce-operator"){
  t.Fatal("unreviewed title, delegated grant or subject leaked")
 }
 q.BudgetBytes=99
 partial,err:=Preview(context.Background(),q,&generatedResolver{items:resolver.items})
 if err!=nil||partial.Preview.ChargedBytes!=99||len(partial.Preview.Targets)!=1{
  t.Fatalf("bounded cost preview not enforced %+v %v",partial,err)
 }
 again,err:=Preview(context.Background(),q,&generatedResolver{items:resolver.items})
 if err!=nil||!reflect.DeepEqual(partial,again){t.Fatal("unreviewed non-determinism")}
 t.Log("R45_BCE_BRIDGE two_hash_pinned_targets=true total_piece_cost=198 one_target_budget=99 canonical_v1_layout_parsed=true authority=none")
}
func TestR45RejectForgedBCEAuthorityAndMetadata(t *testing.T){
 makeCase:=func(fn func(*Shortlist,*generatedResolver))bool{
  q,resolver:=fixture()
  var b Shortlist
  if err:=json.Unmarshal(q.ShortlistJSON,&b);err!=nil{t.Fatal(err)}
  fn(&b,resolver)
  q.ShortlistJSON,_=json.Marshal(b)
  _,err:=Preview(context.Background(),q,resolver)
  return err!=nil
 }
 cases:=map[string]func(*Shortlist,*generatedResolver){
  "schema":func(b *Shortlist,_ *generatedResolver){b.Schema="btse-task-grant-v1"},
  "authority":func(b *Shortlist,_ *generatedResolver){b.Authority="AUTHORIZED"},
  "source":func(b *Shortlist,_ *generatedResolver){b.Provenance="HLIB_VERIFIED"},
  "implicit-acquisition":func(b *Shortlist,_ *generatedResolver){b.ImplicitAcquisition=true},
  "nonzero-acquired":func(b *Shortlist,_ *generatedResolver){b.AcquiredBytes=1},
  "review-not-required":func(b *Shortlist,_ *generatedResolver){b.ReviewRequired=false},
  "unverified-label-upgraded":func(b *Shortlist,_ *generatedResolver){b.Candidates[0].Evidence="MEASURED"},
  "duplicate-target":func(b *Shortlist,_ *generatedResolver){b.Candidates[1]=b.Candidates[0]},
  "malformed-hash":func(b *Shortlist,_ *generatedResolver){b.Candidates[0].InfoHash="not-hex"},
  "missing-resolver":func(_ *Shortlist,g *generatedResolver){g.fail=true},
  "raw-info-hash-tamper":func(_ *Shortlist,g *generatedResolver){
   for k,v:=range g.items{v.InfoRaw=[]byte("tampered-data");g.items[k]=v;break}
  },
  "plan-manifest-tamper":func(_ *Shortlist,g *generatedResolver){
   for k,v:=range g.items{v.Plan.Scope.Manifest="sha256:replaced";g.items[k]=v;break}
  },
  "plan-target-drift":func(_ *Shortlist,g *generatedResolver){
   for k,v:=range g.items{v.Plan.Scope.Target="another-target";g.items[k]=v;break}
  },
  "scope-subject-drift":func(_ *Shortlist,g *generatedResolver){
   for k,v:=range g.items{v.Plan.Scope.Subject="another-subject";g.items[k]=v;break}
  },
  "target-epoch-stale":func(_ *Shortlist,g *generatedResolver){
   for k,v:=range g.items{v.Plan.Scope.Epoch=0;g.items[k]=v;break}
  },
  "wrong-access":func(_ *Shortlist,g *generatedResolver){
   for k,v:=range g.items{v.Plan.Scope.Access="sample";g.items[k]=v;break}
  },
  "spoof-file-length":func(_ *Shortlist,g *generatedResolver){
   for k,v:=range g.items{v.Plan.FileSizes[0]++;g.items[k]=v;break}
  },
  "spoof-piece-sha1":func(_ *Shortlist,g *generatedResolver){
   for k,v:=range g.items{v.Plan.PieceSHA1[0]=strings.Repeat("0",40);g.items[k]=v;break}
  },
  "spoof-piece-length":func(_ *Shortlist,g *generatedResolver){
   for k,v:=range g.items{v.Plan.PieceLength=8192;g.items[k]=v;break}
  },
 }
 for name,change:=range cases{
  if !makeCase(change){t.Errorf("untrusted %s accepted",name)}
 }
 t.Logf("R45_BCE_NEGATIVES cases=%d none_issued_a_grant=true",len(cases))
}
func TestR45RejectUnknownInputAndBounds(t *testing.T){
 q,g:=fixture()
 q.ShortlistJSON=append(q.ShortlistJSON,[]byte("{}")...)
 if _,err:=Preview(context.Background(),q,g);err==nil{t.Fatal("two JSON objects admitted")}
 q,g=fixture()
 var data map[string]any
 _=json.Unmarshal(q.ShortlistJSON,&data)
 data["credential"]="fake"
 q.ShortlistJSON,_=json.Marshal(data)
 if _,err:=Preview(context.Background(),q,g);err==nil{t.Fatal("unknown credential field admitted")}
 q,g=fixture()
 q.ShortlistJSON=[]byte(strings.Repeat("X",64<<10+1))
 if _,err:=Preview(context.Background(),q,g);err==nil{t.Fatal("oversized shortlist admitted")}
 q,g=fixture()
 q.Subject="other-subject"
 if _,err:=Preview(context.Background(),q,g);err==nil{t.Fatal("cross-subject resolution admitted")}
 q,g=fixture()
 q.BudgetBytes=64<<20+1
 if _,err:=Preview(context.Background(),q,g);err==nil{t.Fatal("oversized budget admitted")}
 q,g=fixture()
 q.MaxVisits=0
 if _,err:=Preview(context.Background(),q,g);err==nil{t.Fatal("unbounded solver admitted")}
 t.Log("R45_LIMITS overlong_unknown_field_trailing_body_bad_budget_cross_owner_rejected=true")
}
