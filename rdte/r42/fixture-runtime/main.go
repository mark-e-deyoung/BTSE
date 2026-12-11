//go:build btse_generated_fixture
// R42 test-ONLY process. It cannot be compiled without the explicit build tag,
// and refuses to start without an unmistakable generated-only environment gate.
// It MUST NOT be published, configured as an actual HLIB provider, or deployed
// against real peers, real credentials or production datasets.
package main
import (
 "context"
 "fmt"
 "os"
 "os/signal"
 "strings"
 "syscall"
 task "../../r26/task"
 runtime "../../r41/runtime"
)
const generatedToken="R42_PUBLIC_GENERATED_TEST_TOKEN"
func fixtureScope()task.Scope{return task.Scope{
 Subject:"r42-generated-owner",Target:strings.Repeat("a",40),
 Manifest:"sha256:r42-generated-bencode",Access:"descriptor",
 Grant:"r42-generated-grant",Epoch:1,
}}
type generatedAuth struct{}
func(generatedAuth)Authenticate(_ context.Context,bearer string)(task.Caller,error){
 s:=fixtureScope()
 if bearer!=generatedToken{return task.Caller{},task.ErrAuthority}
 return task.Caller{Subject:s.Subject,Target:s.Target,Manifest:s.Manifest,
  Access:s.Access,Grant:s.Grant,Epoch:s.Epoch},nil
}
type generatedGrant struct{}
func(generatedGrant)Check(_ context.Context,spec task.Spec)error{
 if spec.Scope!=fixtureScope(){return task.ErrAuthority}
 return nil
}
func main(){
 if len(os.Args)!=1||os.Getenv("BTSE_R42_GENERATED_ONLY")!="1"{
  fmt.Fprintln(os.Stderr,"R42 generated-only fixture refuses unsanctioned startup")
  os.Exit(78)
 }
 service,err:=runtime.Start("/state",generatedAuth{},generatedGrant{})
 if err!=nil{
  fmt.Fprintln(os.Stderr,"R42 generated fixture startup refused")
  os.Exit(79)
 }
 fmt.Fprintln(os.Stdout,"R42_GENERATED_ONLY UNIX_CONTROL_RUNNING no_provider=true no_acquisition_endpoint=true production=false")
 sig:=make(chan os.Signal,1)
 signal.Notify(sig,os.Interrupt,syscall.SIGTERM)
 <-sig
 _=service.Close()
 fmt.Fprintln(os.Stdout,"R42_GENERATED_ONLY CLEAN_SHUTDOWN")
}
