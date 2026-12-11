// R27 generated-only bridge for the native libtorrent composition fixture.
// This is an unprivileged research CLI, not an authenticated task service.
package main
import (
 "encoding/base64"
 "encoding/json"
 "fmt"
 "io"
 "os"
 task "../../r26/task"
)
type Command struct {
 Operation string
 Scope task.Scope
 Spec task.Spec
 Attempt uint64
 DataBase64 string
 ChargedBytes int64
}
func main(){
 if len(os.Args)!=2 {fmt.Fprintln(os.Stderr,"expected journal directory");os.Exit(2)}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,16<<10))
 if err!=nil {fail(err)}
 d:=json.NewDecoder(bytesReader(raw));d.DisallowUnknownFields()
 var q Command
 if err=d.Decode(&q);err!=nil {fail(err)}
 if d.Decode(new(any))!=io.EOF {fail(fmt.Errorf("trailing request bytes"))}
 journal,err:=task.Open(os.Args[1]);if err!=nil{fail(err)}
 out:=map[string]any{"operation":q.Operation}
 switch q.Operation{
 case "grant":
  err=journal.Grant(q.Scope)
 case "submit":
  var r task.Record;r,err=journal.Submit(q.Spec);out["record"]=r
 case "claim":
  var a uint64;a,err=journal.Claim(q.Spec);out["attempt"]=a
 case "finish":
  var data []byte
  data,err=base64.StdEncoding.DecodeString(q.DataBase64)
  if err==nil{err=journal.Finish(q.Spec,q.Attempt,data,q.ChargedBytes)}
 case "status":
  var r task.Record;r,err=journal.Status(q.Spec);out["record"]=r
 case "recover":
  err=journal.RecoverExclusive()
 default:err=fmt.Errorf("unknown fixture operation")
 }
 if err!=nil{fail(err)}
 if err=json.NewEncoder(os.Stdout).Encode(out);err!=nil{fail(err)}
}
func bytesReader(b []byte)io.Reader{return &sliceReader{b:b}}
type sliceReader struct {b []byte}
func(s *sliceReader)Read(p []byte)(int,error){if len(s.b)==0{return 0,io.EOF};n:=copy(p,s.b);s.b=s.b[n:];return n,nil}
func fail(err error){fmt.Fprintln(os.Stderr,err);os.Exit(3)}
