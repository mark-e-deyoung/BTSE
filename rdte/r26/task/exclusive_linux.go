//go:build linux

// R31 research: require an OS-owned exclusive lock before touching the durable
// task journal. The Linux flock is scoped to one cooperating local filesystem.
// The original Open() remains an R26 fixture donor and MUST NOT be an alternate
// production entrypoint. This is not a distributed lease or HLIB admission.
package task

import (
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "sync"
 "syscall"
)

var (
 ErrWorkerBusy=errors.New("R31 another process owns the local journal")
 ErrWorkerClosed=errors.New("R31 worker handle closed")
 ErrUnsafeJournalDir=errors.New("R31 journal directory must be private")
)

type ExclusiveWorker struct {
 mu sync.Mutex
 lock *os.File
 store *Store
 closed bool
}

// OpenExclusiveWorker uses Linux kernel flock on a permanent lock inode; do not
// remove the lock file during cleanup, as unlinking it while held permits two
// processes to lock different inodes for the same journal path.
func OpenExclusiveWorker(dir string)(*ExclusiveWorker,error){
 if err:=os.MkdirAll(dir,0700);err!=nil{return nil,err}
 info,err:=os.Lstat(dir)
 if err!=nil{return nil,err}
 if !info.IsDir()||info.Mode().Perm()&0077!=0{return nil,ErrUnsafeJournalDir}
 path:=filepath.Join(dir,"tasks.lock")
 if info,err:=os.Lstat(path);err==nil{
  if !info.Mode().IsRegular()||info.Mode().Perm()&0077!=0{return nil,ErrUnsafeJournalDir}
 }else if !errors.Is(err,os.ErrNotExist){return nil,err}
 f,err:=os.OpenFile(path,os.O_CREATE|os.O_RDWR,0600)
 if err!=nil{return nil,err}
 if err=syscall.Flock(int(f.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);err!=nil{
  _=f.Close()
  if errors.Is(err,syscall.EWOULDBLOCK)||errors.Is(err,syscall.EAGAIN){return nil,ErrWorkerBusy}
  return nil,err
 }
 if info,err:=f.Stat();err!=nil||!info.Mode().IsRegular()||info.Mode().Perm()&0077!=0{
  _=syscall.Flock(int(f.Fd()),syscall.LOCK_UN);_ = f.Close()
  return nil,ErrUnsafeJournalDir
 }
 s,err:=Open(dir)
 if err!=nil{
  _=syscall.Flock(int(f.Fd()),syscall.LOCK_UN);_ = f.Close()
  return nil,fmt.Errorf("R31 journal invalid under exclusive lock: %w",err)
 }
 return &ExclusiveWorker{lock:f,store:s},nil
}

// Every operation keeps the wrapper mutex. A caller never receives the raw Store
// pointer, so it cannot retain access after Close via this entrypoint.
func(w *ExclusiveWorker)with(fn func(*Store)error)error{
 if w==nil{return ErrWorkerClosed}
 w.mu.Lock();defer w.mu.Unlock()
 if w.closed||w.store==nil{return ErrWorkerClosed}
 return fn(w.store)
}
func(w *ExclusiveWorker)Grant(s Scope)error{return w.with(func(store *Store)error{return store.Grant(s)})}
func(w *ExclusiveWorker)Submit(s Spec)(Record,error){
 var r Record
 err:=w.with(func(store *Store)(error){var e error;r,e=store.Submit(s);return e})
 return r,err
}
func(w *ExclusiveWorker)Status(s Spec)(Record,error){
 var r Record
 err:=w.with(func(store *Store)(error){var e error;r,e=store.Status(s);return e})
 return r,err
}
func(w *ExclusiveWorker)Claim(s Spec)(uint64,error){
 var attempt uint64
 err:=w.with(func(store *Store)(error){var e error;attempt,e=store.Claim(s);return e})
 return attempt,err
}
func(w *ExclusiveWorker)Finish(s Spec,attempt uint64,b []byte,charged int64)error{
 return w.with(func(store *Store)error{return store.Finish(s,attempt,b,charged)})
}
func(w *ExclusiveWorker)Cancel(s Spec)error{
 return w.with(func(store *Store)error{return store.Cancel(s)})
}
func(w *ExclusiveWorker)RecoverExclusive()error{
 return w.with(func(store *Store)error{return store.RecoverExclusive()})
}
func(w *ExclusiveWorker)Close()error{
 if w==nil{return nil}
 w.mu.Lock();defer w.mu.Unlock()
 if w.closed{return nil}
 w.closed=true
 w.store=nil
 err1:=syscall.Flock(int(w.lock.Fd()),syscall.LOCK_UN)
 err2:=w.lock.Close()
 if err1!=nil{return err1}
 return err2
}
