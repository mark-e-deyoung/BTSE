//go:build !linux
package task
import "errors"
// R31 Linux-only qualification. No file lock is silently substituted on Windows,
// macOS, BSD or NFS/distributed workers. Explicit unsupported is fail closed.
var ErrWorkerBusy=errors.New("R31 exclusive worker unavailable")
var ErrWorkerClosed=errors.New("R31 exclusive worker unavailable")
var ErrUnsafeJournalDir=errors.New("R31 exclusive worker unavailable")
var ErrExclusiveUnsupported=errors.New("R31 Linux kernel local-filesystem qualification required")
type ExclusiveWorker struct{}
func OpenExclusiveWorker(string)(*ExclusiveWorker,error){return nil,ErrExclusiveUnsupported}
func(w *ExclusiveWorker)Grant(Scope)error{return ErrExclusiveUnsupported}
func(w *ExclusiveWorker)Submit(Spec)(Record,error){return Record{},ErrExclusiveUnsupported}
func(w *ExclusiveWorker)Status(Spec)(Record,error){return Record{},ErrExclusiveUnsupported}
func(w *ExclusiveWorker)Claim(Spec)(uint64,error){return 0,ErrExclusiveUnsupported}
func(w *ExclusiveWorker)Finish(Spec,uint64,[]byte,int64)error{return ErrExclusiveUnsupported}
func(w *ExclusiveWorker)Cancel(Spec)error{return ErrExclusiveUnsupported}
func(w *ExclusiveWorker)RecoverExclusive()error{return ErrExclusiveUnsupported}
func(w *ExclusiveWorker)Close()error{return nil}
