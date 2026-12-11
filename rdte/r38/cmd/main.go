// R38 research CLI: fixture-only loopback task control; never sends peer traffic.
// Credential and typed task body are read from stdin, never argv, URL or a file.
package main
import (
 "context"
 "fmt"
 "os"
 client "../client"
)
func main(){
 if len(os.Args)!=3||(os.Args[1]!="-server"&&os.Args[1]!="-socket"){
  fmt.Fprintln(os.Stderr,"Usage: btse-task -server http://127.0.0.1:PORT | -socket /private/dir/btse.sock (JSON request from stdin)")
  os.Exit(2)
 }
 var status int
 var err error
 if os.Args[1]=="-socket" {
  status,err=client.ExecuteUnix(context.Background(),os.Args[2],os.Stdin,os.Stdout)
 }else{
  status,err=client.Execute(context.Background(),os.Args[2],os.Stdin,os.Stdout)
 }
 if err!=nil{fmt.Fprintln(os.Stderr,"R38 task request refused; no automatic retry");os.Exit(3)}
 if status!=200{os.Exit(4)}
}
