// R43 independent source-safe CLI. Pure cost preview, no peer or network I/O.
// Trust label is always CALLER_SUPPLIED_MANIFEST_UNVERIFIED and NEVER a grant.
package main
import (
 "bytes"
 "encoding/json"
 "fmt"
 "io"
 "os"
 selection "../selection"
)
type output struct {
 Schema string `json:"schema"`
 Result selection.Response `json:"result"`
}
func main(){
 if len(os.Args)!=1{
  fmt.Fprintln(os.Stderr,"R43 accepts ONLY typed advisory JSON from stdin, no flags, URL, credentials or side effects")
  os.Exit(2)
 }
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,256*1024+1))
 if err!=nil||len(raw)>256*1024{fmt.Fprintln(os.Stderr,"R43 input budget rejected");os.Exit(3)}
 decoder:=json.NewDecoder(bytes.NewReader(raw));decoder.DisallowUnknownFields()
 var q selection.Request
 if err=decoder.Decode(&q);err!=nil{
  fmt.Fprintln(os.Stderr,"R43 malformed advisory request refused");os.Exit(3)
 }
 var extra any
 if err=decoder.Decode(&extra);err!=io.EOF{
  fmt.Fprintln(os.Stderr,"R43 trailing request content refused");os.Exit(3)
 }
 result,err:=selection.Solve(q)
 if err!=nil{fmt.Fprintln(os.Stderr,"R43 invalid or mixed-scope plan refused");os.Exit(3)}
 if result.Authorization!="NONE_ADVISORY_ONLY"||result.PayloadBytesRequested!=0||result.ImplicitAcquisition{
  fmt.Fprintln(os.Stderr,"R43 no acquisition grant can be issued");os.Exit(4)
 }
 if err=json.NewEncoder(os.Stdout).Encode(output{Schema:"btse-advisory-union-v0",Result:result});err!=nil{
  fmt.Fprintln(os.Stderr,"R43 output failed");os.Exit(4)
 }
}
