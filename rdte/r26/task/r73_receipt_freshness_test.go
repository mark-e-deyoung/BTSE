package task

// Independent deterministic receipt-time and cancellation controls. Generated
// projections, not a trusted broker or a grant for actual provider effects.
import (
 "context"
 "errors"
 "testing"
 "time"
)
type r73DelayedSource struct {
 credential CredentialProjection
 grant GrantProjection
 onRead func(context.Context)
 calls int
}
func(s *r73DelayedSource)AuthenticateCaller(ctx context.Context,_ string)(CredentialProjection,error){
 s.calls++;s.onRead(ctx);return s.credential,nil
}
func(s *r73DelayedSource)ReadCurrentGrant(ctx context.Context,_ Scope)(GrantProjection,error){
 s.calls++;s.onRead(ctx);return s.grant,nil
}
func TestR73ReceiptTimeRefusals(t *testing.T){
 p,_,_:=fixturePlan()
 spec:=specForPiece(p,16384,"r73-fence")
 for _,kind:=range []string{"credential","grant"}{
  for _,scenario:=range []string{"expires-in-call","stale-at-receipt","late-fresh","clock-regression","cancel-during-call","pre-cancelled"}{
   t.Run(kind+"/"+scenario,func(t *testing.T){
    fence,base:=r32Fixture(p)
    now:=time.Unix(r32Now,0)
    fence.Now=func()time.Time{return now}
    ctx,cancel:=context.WithCancel(context.Background());defer cancel()
    src:=&r73DelayedSource{credential:base.credential,grant:base.grant}
    src.onRead=func(_ context.Context){
     switch scenario {
     case "expires-in-call":now=now.Add(2*time.Second)
     case "stale-at-receipt":now=now.Add(2*time.Second)
     case "late-fresh":
      now=now.Add(4*time.Second)
      src.credential.ObservedUnix=now.Unix();src.grant.ObservedUnix=now.Unix()
     case "clock-regression":now=now.Add(-time.Second)
     case "cancel-during-call":cancel()
     }
    }
    switch scenario{
    case "expires-in-call":src.credential.ExpiresUnix=r32Now+1;src.grant.ExpiresUnix=r32Now+1
    case "stale-at-receipt":src.credential.ObservedUnix=r32Now-2;src.grant.ObservedUnix=r32Now-2
    case "late-fresh":
      // Previous code sees future evidence, already refuses that case;
      // the separate latency case uses a still-fresh observation at start.
      src.onRead=func(_ context.Context){
       now=now.Add(4*time.Second)
      }
      fence.MaxAge=3*time.Second
    case "pre-cancelled":cancel()
    }
    fence.Source=src
    var err error
    if kind=="credential"{_,err=fence.Authenticate(ctx,r32Token)}else{err=fence.Check(ctx,spec)}
    if !errors.Is(err,ErrAuthority){t.Fatalf("R73_LATE_AUTHORITY_ACCEPTED %s/%s",kind,scenario)}
    if scenario=="pre-cancelled"&&src.calls!=0{t.Fatal("cancelled caller contacted broker")}
   })
  }
 }
}
func TestR73FreshReceiptPositiveAndNewObservation(t *testing.T){
 p,_,_:=fixturePlan();spec:=specForPiece(p,16384,"r73-fresh")
 for _,kind:=range []string{"credential","grant"}{
  t.Run(kind,func(t *testing.T){
   fence,base:=r32Fixture(p)
   now:=time.Unix(r32Now,0)
   fence.Now=func()time.Time{return now}
   src:=&r73DelayedSource{credential:base.credential,grant:base.grant}
   src.onRead=func(ctx context.Context){
    if _,ok:=ctx.Deadline();!ok{t.Error("bounded context not propagated")}
    now=now.Add(time.Second)
    src.credential.ObservedUnix=now.Unix()
    src.grant.ObservedUnix=now.Unix()
   }
   fence.Source=src
   var err error
   if kind=="credential"{_,err=fence.Authenticate(context.Background(),r32Token)}else{err=fence.Check(context.Background(),spec)}
   if err!=nil||src.calls!=1{t.Fatalf("valid fresh reply refused: %v",err)}
  })
 }
}
func TestR73RealDeadlineLatePositiveRefused(t *testing.T){
 p,_,_:=fixturePlan();spec:=specForPiece(p,16384,"r73-deadline")
 for _,kind:=range []string{"credential","grant"}{
  t.Run(kind,func(t *testing.T){
   fence,base:=r32Fixture(p)
   fence.MaxAge=time.Second
   ctx,cancel:=context.WithTimeout(context.Background(),20*time.Millisecond);defer cancel()
   src:=&r73DelayedSource{credential:base.credential,grant:base.grant,
    onRead:func(_ context.Context){<-ctx.Done()}} // deliberately ignores adapter context
   fence.Source=src
   var err error
   if kind=="credential"{_,err=fence.Authenticate(ctx,r32Token)}else{err=fence.Check(ctx,spec)}
   if !errors.Is(err,ErrAuthority){t.Fatal("R73_LATE_AUTHORITY_ACCEPTED real deadline")}
  })
 }
}
