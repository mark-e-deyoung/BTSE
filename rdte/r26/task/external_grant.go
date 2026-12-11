// R32 bounded external-identity/grant projection contract, generated fixtures only.
// NOT an HLIB protocol implementation, credential issuer, verifier of real provider
// signatures, native TrueNAS session, or production accepted adapter.
// The only authority source is the injected external broker; no fallback grants.
package task
import (
 "context"
 "errors"
 "time"
)
const BrokerAudience="btse-task-v1"
type CredentialProjection struct{
 Scope Scope
 Issuer string
 Audience string
 CredentialState string // "VALID" requires independent upstream/provider proof
 ProviderState string // provider credential revocation must be checked separately
 ExpiresUnix int64
 ObservedUnix int64
 EvidenceID string
}
type GrantProjection struct{
 Scope Scope
 Issuer string
 Audience string
 GrantState string
 ProviderState string // metadata grant revocation alone is insufficient
 ResourceRevision string
 ExpiresUnix int64
 ObservedUnix int64
 EvidenceID string
}
// ExternalAuthoritySource must be implemented by the owning identity/provider
// stack. No endpoint, implicit network fallback, or trust-store is manufactured.
type ExternalAuthoritySource interface{
 AuthenticateCaller(context.Context,string)(CredentialProjection,error)
 ReadCurrentGrant(context.Context,Scope)(GrantProjection,error)
}
type FreshBrokerFence struct{
 Source ExternalAuthoritySource
 Now func()time.Time
 MaxAge time.Duration
}
func (b *FreshBrokerFence)clock()(int64,error){
 if b==nil||b.Source==nil||b.Now==nil||b.MaxAge<=0||b.MaxAge>10*time.Second{
  return 0,ErrAuthority
 }
 return b.Now().Unix(),nil
}
func(b *FreshBrokerFence)fresh(now,observed,expires int64)bool{
 // Fail closed on missing, future, stale, expired or unbounded observations.
 return observed>0&&observed<=now&&now-observed<=int64(b.MaxAge/time.Second)&&expires>now
}
func(b *FreshBrokerFence)Authenticate(ctx context.Context,bearer string)(Caller,error){
 now,err:=b.clock();if err!=nil||bearer==""{return Caller{},ErrAuthority}
 p,err:=b.Source.AuthenticateCaller(ctx,bearer)
 if err!=nil||!valid(p.Scope)||p.Issuer==""||p.EvidenceID==""||
  p.Audience!=BrokerAudience||p.CredentialState!="VALID"||p.ProviderState!="VALID"||
  !b.fresh(now,p.ObservedUnix,p.ExpiresUnix) {return Caller{},ErrAuthority}
 return Caller{Subject:p.Scope.Subject,Target:p.Scope.Target,Manifest:p.Scope.Manifest,
  Access:p.Scope.Access,Grant:p.Scope.Grant,Epoch:p.Scope.Epoch},nil
}
func(b *FreshBrokerFence)Check(ctx context.Context,spec Spec)error{
 now,err:=b.clock();if err!=nil||!validSpec(spec){return ErrAuthority}
 p,err:=b.Source.ReadCurrentGrant(ctx,spec.Scope)
 if err!=nil||!valid(p.Scope)||p.Scope!=spec.Scope||p.Issuer==""||
  p.EvidenceID==""||p.ResourceRevision==""||p.Audience!=BrokerAudience||
  p.GrantState!="ACTIVE"||p.ProviderState!="VALID"||
  !b.fresh(now,p.ObservedUnix,p.ExpiresUnix){return ErrAuthority}
 return nil
}
var _ RequestAuthenticator=(*FreshBrokerFence)(nil)
var _ Admission=(*FreshBrokerFence)(nil)
var _=errors.Is // reserved for external source implementations.
