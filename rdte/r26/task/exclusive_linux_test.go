//go:build linux
package task
import(
 "errors"
 "os"
 "os/exec"
 "path/filepath"
 "sync"
 "testing"
)
func TestR31WorkerChild(t *testing.T){
 role:=os.Getenv("R31_CHILD")
 if role==""{return}
 dir:=os.Getenv("R31_JOURNAL")
 worker,err:=OpenExclusiveWorker(dir)
 if role=="probe" {
  if errors.Is(err,ErrWorkerBusy){os.Exit(31)}
  if err!=nil{os.Exit(41)}
  _=worker.Close();os.Exit(0)
 }
 if err!=nil{os.Exit(42)}
 if role=="crash"{
  scope:=scope("r31-fixture-owner","r31-fixture-target")
  key:=spec(scope,"r31-crashed")
  if n,err:=worker.Claim(key);err!=nil||n!=1{os.Exit(43)}
  os.Exit(27)
 }
 os.Exit(44)
}
func R31child(dir,role string)*exec.Cmd{
 cmd:=exec.Command(os.Args[0],"-test.run=^TestR31WorkerChild$")
 cmd.Env=append(os.Environ(),"R31_CHILD="+role,"R31_JOURNAL="+dir)
 return cmd
}
func TestR31KernelLockBlocksIndependentProcesses(t *testing.T){
 dir:=t.TempDir()
 if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 worker,err:=OpenExclusiveWorker(dir);if err!=nil{t.Fatal(err)}
 defer worker.Close()
 if _,err:=OpenExclusiveWorker(dir);!errors.Is(err,ErrWorkerBusy){
  t.Fatalf("duplicate owner in same process admitted %v",err)
 }
 const competitors=8
 results:=make(chan error,competitors)
 var wg sync.WaitGroup
 for i:=0;i<competitors;i++{
  wg.Add(1);go func(){defer wg.Done();err:=R31child(dir,"probe").Run();results<-err}()
 }
 wg.Wait();close(results)
 for err:=range results{
  exit,ok:=err.(*exec.ExitError)
  if !ok||exit.ExitCode()!=31{t.Fatalf("second writer was not refused: %v",err)}
 }
 if err:=worker.Close();err!=nil{t.Fatal(err)}
 if err:=R31child(dir,"probe").Run();err!=nil{t.Fatal("owner not released",err)}
 if _,err:=worker.Status(spec(scope("r31-fixture-owner","r31-fixture-target"),"x"));!errors.Is(err,ErrWorkerClosed){
  t.Fatal("closed wrapper still allowed state access",err)
 }
 t.Log("R31_KERNEL_LOCK competing_subprocesses=8 all_refused=true unlocked_by_close=true after_close_rejected=true")
}
func TestR31AbruptExitReleasesKernelLockAndFencesUnknown(t *testing.T){
 dir:=t.TempDir()
 if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
 owner,err:=OpenExclusiveWorker(dir);if err!=nil{t.Fatal(err)}
 s:=scope("r31-fixture-owner","r31-fixture-target")
 key:=spec(s,"r31-crashed")
 if err:=owner.Grant(s);err!=nil{t.Fatal(err)}
 if _,err:=owner.Submit(key);err!=nil{t.Fatal(err)}
 if err:=owner.Close();err!=nil{t.Fatal(err)}
 failed:=R31child(dir,"crash").Run()
 exit,ok:=failed.(*exec.ExitError)
 if !ok||exit.ExitCode()!=27{t.Fatal("child did not exit after durable claim",failed)}
 acquired,err:=OpenExclusiveWorker(dir)
 if err!=nil{t.Fatal("kernel did not release crashed owner lock",err)}
 defer acquired.Close()
 before,err:=acquired.Status(key)
 if err!=nil||before.State!="RUNNING"||before.Attempt!=1{
  t.Fatalf("crash lost durable RUNNING %+v %v",before,err)
 }
 if err:=acquired.RecoverExclusive();err!=nil{t.Fatal(err)}
 after,err:=acquired.Status(key)
 if err!=nil||after.State!="UNKNOWN"{t.Fatalf("recovered unsafe state %+v %v",after,err)}
 if _,err:=acquired.Claim(key);!errors.Is(err,ErrState){t.Fatal("auto requeued UNKNOWN",err)}
 same,err:=acquired.Submit(key)
 if err!=nil||same.State!="UNKNOWN"{t.Fatalf("retry was accepted %+v %v",same,err)}
 if err:=acquired.Finish(key,1,[]byte("fake"),16384);!errors.Is(err,ErrState){
  t.Fatal("stale worker completed after recovery",err)
 }
 t.Log("R31_CRASH kernel_release=true durable_running=true terminal_unknown=true no_auto_replay=true")
}
func TestR31OwnerRejectsUnsafeFilesystemState(t *testing.T){
 base:=t.TempDir()
 dir:=filepath.Join(base,"too-open")
 if err:=os.Mkdir(dir,0755);err!=nil{t.Fatal(err)}
 if _,err:=OpenExclusiveWorker(dir);!errors.Is(err,ErrUnsafeJournalDir){
  t.Fatal("unsafe permission unexpectedly admitted",err)
 }
 safe:=filepath.Join(base,"safe")
 owner,err:=OpenExclusiveWorker(safe);if err!=nil{t.Fatal(err)}
 if err:=owner.Close();err!=nil{t.Fatal(err)}
 if err:=os.Remove(filepath.Join(safe,"tasks.lock"));err!=nil{t.Fatal(err)}
 if err:=os.Symlink(filepath.Join(base,"missing-destination"),filepath.Join(safe,"tasks.lock"));err!=nil{t.Fatal(err)}
 if _,err:=OpenExclusiveWorker(safe);!errors.Is(err,ErrUnsafeJournalDir){
  t.Fatal("lock symlink not rejected",err)
 }
 t.Log("R31_LOCK refusal_unsafe_permissions=true refusal_lock_symlink=true")
}
