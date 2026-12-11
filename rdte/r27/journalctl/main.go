// R27 generated-only bridge for the native libtorrent composition fixture.
// This is an unprivileged research CLI, not an authenticated task service.
package main
import (
 "context"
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
 Plan task.PiecePlan
 PieceIndex int
 PieceBase64 string
}
func main(){
 if len(os.Args)!=2 {fmt.Fprintln(os.Stderr,"expected journal directory");os.Exit(2)}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,128<<10))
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
 case "prepare-piece":
  engine:=task.PieceTask{Store:journal,Admit:fixturePermit{q.Plan.Scope}}
  var record task.Record
  record,err=engine.Prepare(context.Background(),q.Spec,q.Plan)
  out["record"]=record
 case "execute-piece":
  var piece []byte
  piece,err=base64.StdEncoding.DecodeString(q.PieceBase64)
  if err==nil{
   engine:=task.PieceTask{Store:journal,Admit:fixturePermit{q.Plan.Scope}}
   source:=fixturePiece{base:int64(q.PieceIndex)*q.Plan.PieceLength,data:piece}
   var returned []byte
   var receipt task.PieceReceipt
   returned,receipt,err=engine.Acquire(context.Background(),q.Spec,q.Plan,source)
   if err==nil{
    out["content_base64"]=base64.StdEncoding.EncodeToString(returned)
    out["receipt"]=receipt
   }
  }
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

type fixturePermit struct{scope task.Scope}
func(p fixturePermit)Check(_ context.Context,s task.Spec)error {
 if s.Scope!=p.scope{return task.ErrAuthority};return nil
}
type fixturePiece struct{base int64;data []byte}
func(p fixturePiece)ReadAt(b []byte,offset int64)(int,error) {
 if offset!=p.base||len(b)!=len(p.data){return 0,fmt.Errorf("unadmitted generated piece range")}
 return copy(b,p.data),nil
}
