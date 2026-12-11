// R33: common task journal contract for the one BTSE task authority.
// The original Store remains a generated R26 donor. Linux runtime candidates
// must enter through OpenExclusiveWorker plus NewLockedTaskAPI.
package task
type TaskJournal interface {
 Grant(Scope) error
 Submit(Spec)(Record,error)
 Status(Spec)(Record,error)
 Claim(Spec)(uint64,error)
 Finish(Spec,uint64,[]byte,int64)error
 Cancel(Spec)error
}
var _ TaskJournal=(*Store)(nil)
var _ TaskJournal=(*ExclusiveWorker)(nil)
// This constructor cannot silently adopt a legacy, unlocked Store.
func NewLockedTaskAPI(owner *ExclusiveWorker,auth RequestAuthenticator,grant Admission)(*TaskAPI,error){
 if owner==nil||auth==nil||grant==nil{return nil,ErrWorkerClosed}
 return &TaskAPI{Engine:&PieceTask{Store:owner,Admit:grant},Auth:auth},nil
}
