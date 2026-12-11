//go:build btse_generated_fixture
// Emits ONLY public generated fixture task requests. No provider credentials.
package main
import(
 "crypto/sha1"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "os"
 "strings"
 task "../../r26/task"
)
func main(){
 if len(os.Args)!=2||os.Getenv("BTSE_R42_GENERATED_ONLY")!="1"{os.Exit(78)}
 scope:=task.Scope{Subject:"r42-generated-owner",Target:strings.Repeat("a",40),
  Manifest:"sha256:r42-generated-bencode",Access:"descriptor",Grant:"r42-generated-grant",Epoch:1}
 p1:=make([]byte,4096);p2:=make([]byte,100)
 for i:=range p1{p1[i]=byte(i%251)}
 for i:=range p2{p2[i]=byte((i+13)%251)}
 a,b:=sha1.Sum(p1),sha1.Sum(p2)
 plan:=task.PiecePlan{Scope:scope,FileIndex:1,
  FileSizes:[]int64{4096,100},PieceLength:4096,
  PieceSHA1:[]string{hex.EncodeToString(a[:]),hex.EncodeToString(b[:])},
  Offset:0,Length:100,
 }
 encoded,_:=json.Marshal(plan);hash:=sha256.Sum256(encoded)
 spec:=task.Spec{Scope:scope,RequestID:"r42-generated-request",
  PlanHash:hex.EncodeToString(hash[:]),HardBytes:100}
 var body any
 switch os.Args[1]{
 case "prepare":body=struct{Spec task.Spec;Plan task.PiecePlan}{spec,plan}
 case "status","cancel":body=struct{Spec task.Spec}{spec}
 default:
  fmt.Fprintln(os.Stderr,"R42 generated operation refused")
  os.Exit(78)
 }
 _=json.NewEncoder(os.Stdout).Encode(map[string]any{
  "Operation":os.Args[1],"Token":"R42_PUBLIC_GENERATED_TEST_TOKEN","Body":body,
 })
}
