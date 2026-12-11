package metainfo

import(
 "bytes"
 "crypto/sha1"
 "crypto/sha256"
 "encoding/hex"
 "fmt"
 "sort"
 "strings"
 "testing"
 task "../../r26/task"
)
func encoded(v any)[]byte{
 var out bytes.Buffer
 var walk func(any)
 walk=func(x any){
  switch n:=x.(type){
  case int64:fmt.Fprintf(&out,"i%de",n)
  case []byte:fmt.Fprintf(&out,"%d:",len(n));out.Write(n)
  case string:walk([]byte(n))
  case []any:
   out.WriteByte('l');for _,item:=range n{walk(item)};out.WriteByte('e')
  case map[string]any:
   keys:=make([]string,0,len(n));for k:=range n{keys=append(keys,k)}
   sort.Strings(keys);out.WriteByte('d')
   for _,k:=range keys{walk(k);walk(n[k])}
   out.WriteByte('e')
  default:panic("generated fixture type")
  }
 }
 walk(v);return out.Bytes()
}
func makeInfo(multi bool)([]byte,task.PiecePlan){
 data:=make([]byte,4096+99)
 for i:=range data{data[i]=byte(i%251)}
 a,b:=sha1.Sum(data[:4096]),sha1.Sum(data[4096:])
 hashes:=[]string{hex.EncodeToString(a[:]),hex.EncodeToString(b[:])}
 pieces:=append(append([]byte{},a[:]...),b[:]...)
 var dictionary map[string]any
 var sizes []int64
 var fileIndex int
 var length int64
 if multi{
  dictionary=map[string]any{"name":"generated-bundle",
   "files":[]any{
    map[string]any{"length":int64(4096),"path":[]any{"primary.bin"}},
    map[string]any{"length":int64(99),"path":[]any{"description.nfo"}},
   },"piece length":int64(4096),"pieces":pieces}
  sizes=[]int64{4096,99};fileIndex=1;length=99
 }else{
  dictionary=map[string]any{"name":"generated.bin","length":int64(4195),
   "piece length":int64(4096),"pieces":pieces}
  sizes=[]int64{4195};fileIndex=0;length=99
 }
 raw:=encoded(dictionary)
 h:=sha1.Sum(raw);d:=sha256.Sum256(raw)
 return raw,task.PiecePlan{
  Scope:task.Scope{Target:hex.EncodeToString(h[:]),Manifest:"sha256:"+hex.EncodeToString(d[:]),
   Subject:"generated-actor",Grant:"generated-grant",Access:"descriptor",Epoch:7},
  FileSizes:sizes,PieceLength:4096,PieceSHA1:hashes,FileIndex:fileIndex,Offset:0,Length:length,
 }
}
func TestR47CanonicalSingleAndMultifileLayoutMatches(t *testing.T){
 for _,multi:=range []bool{false,true}{
  raw,plan:=makeInfo(multi)
  got,err:=DecodeInfo(raw)
  if err!=nil{t.Fatalf("independent v1 layout refused multi=%t: %v",multi,err)}
  if len(got.FileSizes)!=len(plan.FileSizes)||got.PieceLength!=4096||
   len(got.PieceSHA1)!=2||got.InfoSHA1!=plan.Scope.Target||
   got.ManifestSHA256!=plan.Scope.Manifest{
   t.Fatalf("v1 decoded layout inconsistent multi=%t %+v",multi,got)
  }
  if err:=VerifyPlan(raw,plan);err!=nil{t.Fatal(err)}
 }
 t.Log("R47_BENCODE v1_single=true v1_multifile=true canonical_infohash_and_sha256=true exact_piece_hashes=true")
}
func TestR47IndependentlyParsedGeometryRejectsResolverSpoof(t *testing.T){
 raw,p:=makeInfo(true)
 cases:=[]struct{name string;change func(*task.PiecePlan)}{
  {"file-length",func(x *task.PiecePlan){x.FileSizes[0]++}},
  {"piece-length",func(x *task.PiecePlan){x.PieceLength=8192}},
  {"piece-sha",func(x *task.PiecePlan){x.PieceSHA1[0]=strings.Repeat("0",40)}},
  {"target",func(x *task.PiecePlan){x.Scope.Target=strings.Repeat("a",40)}},
  {"manifest",func(x *task.PiecePlan){x.Scope.Manifest="sha256:replaced"}},
  {"missing-file",func(x *task.PiecePlan){x.FileSizes=x.FileSizes[:1]}},
  {"extra-piece",func(x *task.PiecePlan){x.PieceSHA1=append(x.PieceSHA1,strings.Repeat("a",40))}},
 }
 for _,c:=range cases{
  x:=p
  x.FileSizes=append([]int64(nil),p.FileSizes...)
  x.PieceSHA1=append([]string(nil),p.PieceSHA1...)
  c.change(&x)
  if err:=VerifyPlan(raw,x);err==nil{t.Errorf("%s spoofed metadata was accepted",c.name)}
 }
 t.Logf("R47_LAYOUT_SPOOF rejected=%d immutable_info_binding=true",len(cases))
}
func TestR47MalformedInfoAndUnsafeFilePathsFailClosed(t *testing.T){
 raw,_:=makeInfo(true)
 vectors:=map[string][]byte{
  "trailing":append(append([]byte(nil),raw...),[]byte("e")...),
  "unknown-type":[]byte("n"),
  "empty":[]byte(""),
  "empty-dict":[]byte("de"),
  "unordered-keys":[]byte("d4:name1:x6:lengthi1e12:piece lengthi4096e6:pieces20:abcdefghijklmnopqrste"),
  "duplicate-keys":[]byte("d4:name1:x4:name1:y6:lengthi1e12:piece lengthi4096e6:pieces20:abcdefghijklmnopqrste"),
  "noncanon-int":[]byte("d6:lengthi01e4:name1:x12:piece lengthi4096e6:pieces20:abcdefghijklmnopqrste"),
  "negativezero":[]byte("d6:lengthi-0e4:name1:x12:piece lengthi4096e6:pieces20:abcdefghijklmnopqrste"),
  "missing-piece-hashes":encoded(map[string]any{"name":"a","length":int64(1),"piece length":int64(4096),"pieces":[]byte{}}),
  "wrong-piece-count":encoded(map[string]any{"name":"a","length":int64(4097),"piece length":int64(4096),"pieces":make([]byte,20)}),
  "hybrid-v2":encoded(map[string]any{"name":"a","length":int64(4096),"piece length":int64(4096),"pieces":make([]byte,20),"meta version":int64(2)}),
  "directory-traversal":encoded(map[string]any{"name":"safe","files":[]any{
    map[string]any{"length":int64(1),"path":[]any{"..","outside.txt"}},
   },"piece length":int64(4096),"pieces":make([]byte,20)}),
  "windows-reserved-path":encoded(map[string]any{"name":"safe","files":[]any{
    map[string]any{"length":int64(1),"path":[]any{"CON.txt"}},
   },"piece length":int64(4096),"pieces":make([]byte,20)}),
  "symlink-attr":encoded(map[string]any{"name":"safe","files":[]any{
    map[string]any{"length":int64(1),"path":[]any{"link"},"attr":"l"},
   },"piece length":int64(4096),"pieces":make([]byte,20)}),
  "both-length-and-files":encoded(map[string]any{"name":"safe","length":int64(1),"files":[]any{
    map[string]any{"length":int64(1),"path":[]any{"a"}},
   },"piece length":int64(4096),"pieces":make([]byte,20)}),
  "oversized":make([]byte,(2<<20)+1),
 }
 for name,input:=range vectors{
  if _,err:=DecodeInfo(input);err==nil{t.Errorf("malformed %s admitted",name)}
 }
 for i:=0;i<64;i++{
  mutation:=append([]byte(nil),raw...)
  index:=(i*67+11)%len(mutation)
  mutation[index]^=byte(1+(i%251))
  if bytes.Equal(mutation,raw){t.Fatal("mutator unchanged")}
  if _,err:=DecodeInfo(mutation);err==nil{
   // A correctly parsed but mutated info must NEVER be accepted against the
   // original immutable sha1/sha256 plan identity.
   _,plan:=makeInfo(true)
   if err:=VerifyPlan(mutation,plan);err==nil{t.Errorf("mutated info %d reused prior digest",i)}
  }
 }
 t.Logf("R47_REDTEAM malformed_vectors=%d mutated_info=64 original_identity_reuse=0",len(vectors))
}
