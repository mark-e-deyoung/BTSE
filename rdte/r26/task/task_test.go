package task
import(
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "reflect"
 "sync"
 "testing"
)
func scope(sub,target string)Scope{
 return Scope{Subject:sub,Target:target,Manifest:"generated-manifest-1",Access:"descriptor",Grant:"fixture-grant",Epoch:1}
}
func spec(s Scope,id string)Spec{
 h:=sha256.Sum256([]byte("generated-plan:"+id))
 return Spec{Scope:s,RequestID:id,PlanHash:hex.EncodeToString(h[:]),HardBytes:16384}
}
func TestR26MultiTargetIsolationIdempotencyAndScope(t *testing.T){
 st,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)}
 a:=spec(scope("user-1","fixture-a"),"same-id")
 b:=spec(scope("user-1","fixture-b"),"same-id")
 c:=spec(scope("user-2","fixture-a"),"same-id")
 for _,x:=range []Spec{a,b,c}{if err=st.Grant(x.Scope);err!=nil{t.Fatal(err)};if _,err=st.Submit(x);err!=nil{t.Fatal(err)}}
 if _,err=st.Submit(a);err!=nil{t.Fatal("identical replay:",err)}
 drift:=a;drift.PlanHash=spec(a.Scope,"other").PlanHash
 if _,err=st.Submit(drift);!errors.Is(err,ErrConflict){t.Fatalf("idempotency conflict %v",err)}
 var wg sync.WaitGroup;attempts:=make(chan uint64,20)
 for i:=0;i<20;i++{wg.Add(1);go func(){defer wg.Done();v,e:=st.Claim(a);if e==nil{attempts<-v}}()}
 wg.Wait();close(attempts)
 wins:=0;for attempt:=range attempts{wins++;if attempt!=1{t.Fatal("attempt drift",attempt)}}
 if wins!=1{t.Fatalf("claims=%d expected exactly one",wins)}
 if err=st.Finish(a,1,[]byte("synthetic-descriptor"),16384);err!=nil{t.Fatal(err)}
 for _,x:=range []Spec{b,c}{r,e:=st.Status(x);if e!=nil||r.State!="QUEUED"{t.Fatalf("cross-scope contamination %+v %v",r,e)}}
 if err=st.Cancel(a);!errors.Is(err,ErrState){t.Fatal("terminal task cancelled",err)}
 next:=a.Scope;next.Epoch=2;next.Grant="fixture-grant-2"
 if err=st.Grant(next);err!=nil{t.Fatal(err)}
 if _,err=st.Status(a);!errors.Is(err,ErrAuthority){t.Fatal("stale verified range readable",err)}
 if _,err=st.Status(b);err!=nil{t.Fatal("unrelated target failed",err)}
 if _,err=st.Status(c);err!=nil{t.Fatal("unrelated subject failed",err)}
 t.Logf("R26_JOURNAL multi_targets=2 subjects=2 request_ids_reused=true winning_claims=%d stale_verified_read_denied=true",wins)
}
func TestR26CrashChild(t *testing.T){
 if os.Getenv("R26_CHILD_CRASH")!="yes"{return}
 st,err:=Open(os.Getenv("R26_JOURNAL_DIR"));if err!=nil{os.Exit(41)}
 s:=spec(scope("user-1","fixture-a"),"crash")
 if n,e:=st.Claim(s);e!=nil||n!=1{os.Exit(42)}
 os.Exit(27)
}
func TestR26CrashUnknownAndExplicitReconciliation(t *testing.T){
 dir:=t.TempDir();st,err:=Open(dir);if err!=nil{t.Fatal(err)}
 x:=spec(scope("user-1","fixture-a"),"crash")
 if err=st.Grant(x.Scope);err!=nil{t.Fatal(err)}
 if _,err=st.Submit(x);err!=nil{t.Fatal(err)}
 cmd:=exec.Command(os.Args[0],"-test.run=^TestR26CrashChild$")
 cmd.Env=append(os.Environ(),"R26_CHILD_CRASH=yes","R26_JOURNAL_DIR="+dir)
 err=cmd.Run();if err==nil{t.Fatal("child unexpectedly survived")}
 if xerr,ok:=err.(*exec.ExitError);!ok||xerr.ExitCode()!=27{t.Fatal("child crashed unexpectedly:",err)}
 st,err=Open(dir);if err!=nil{t.Fatal(err)}
 running,err:=st.Status(x);if err!=nil||running.State!="RUNNING"{t.Fatalf("claimed task not durable %+v %v",running,err)}
 if err=st.RecoverExclusive();err!=nil{t.Fatal(err)}
 st,err=Open(dir);if err!=nil{t.Fatal(err)}
 unknown,err:=st.Status(x);if err!=nil||unknown.State!="UNKNOWN"{t.Fatalf("UNKNOWN not durable %+v %v",unknown,err)}
 if _,err=st.Claim(x);!errors.Is(err,ErrState){t.Fatal("unknown automatically re-issued",err)}
 if _,err=st.Submit(x);err!=nil{t.Fatal("same-id readback",err)}
 if err=st.Finish(x,1,[]byte("synthetic"),16384);!errors.Is(err,ErrState){t.Fatal("post-crash stale completion succeeded",err)}
 t.Log("R26_JOURNAL crash_exit=27 precrash_RUNNING_durable=true recovered_UNKNOWN=true automatic_replay=0")
}
func TestR26CostCancellationAndMutation(t *testing.T){
 st,err:=Open(t.TempDir());if err!=nil{t.Fatal(err)}
 a:=spec(scope("user-1","fixture-a"),"cancel")
 if err=st.Grant(a.Scope);err!=nil{t.Fatal(err)}
 if _,err=st.Submit(a);err!=nil{t.Fatal(err)}
 n,err:=st.Claim(a);if err!=nil{t.Fatal(err)}
 if err=st.Finish(a,n,[]byte("synthetic"),a.HardBytes+1);!errors.Is(err,ErrState){t.Fatal("overbudget completed",err)}
 if err=st.Finish(a,n+1,[]byte("synthetic"),a.HardBytes);!errors.Is(err,ErrState){t.Fatal("wrong attempt completed",err)}
 if err=st.Cancel(a);err!=nil{t.Fatal(err)}
 if err=st.Finish(a,n,[]byte("synthetic"),a.HardBytes);!errors.Is(err,ErrState){t.Fatal("cancelled task completed",err)}
 r,err:=st.Status(a);if err!=nil||r.State!="CANCELLED"{t.Fatalf("cancel lost %+v %v",r,err)}
 t.Log("R26_JOURNAL overbudget_denied=true late_finish_denied=true wrong_attempt_denied=true")
}
func TestR26AtomicFailureAndCorruption(t *testing.T){
 dir:=t.TempDir();st,err:=Open(dir);if err!=nil{t.Fatal(err)}
 a:=spec(scope("user-1","fixture-a"),"atomic")
 if err=st.Grant(a.Scope);err!=nil{t.Fatal(err)}
 before,err:=os.ReadFile(filepath.Join(dir,"tasks.json"));if err!=nil{t.Fatal(err)}
 st.failNext=true
 if _,err=st.Submit(a);err==nil{t.Fatal("injected write failure accepted")}
 after,err:=os.ReadFile(filepath.Join(dir,"tasks.json"));if err!=nil{t.Fatal(err)}
 if !reflect.DeepEqual(before,after){t.Fatal("failed transaction mutated disk")}
 if _,err=st.Status(a);!errors.Is(err,ErrState){t.Fatal("failed transaction mutated RAM",err)}
 if _,err=st.Submit(a);err!=nil{t.Fatal(err)}
 raw,err:=os.ReadFile(filepath.Join(dir,"tasks.json"));if err!=nil{t.Fatal(err)}
 raw[len(raw)/2]^=1
 if err=os.WriteFile(filepath.Join(dir,"tasks.json"),raw,0600);err!=nil{t.Fatal(err)}
 if _,err=Open(dir);!errors.Is(err,ErrCorrupt){t.Fatalf("corruption not detected: %v",err)}
 t.Log("R26_JOURNAL precommit_failure_atomic=true checksum_corruption_detected=true checksum_is_not_authentication")
}
func ExampleScope(){fmt.Println(scope("fixture-user","fixture-target").Access)
 // Output: descriptor
}
