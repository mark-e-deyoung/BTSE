package identity

import (
    "crypto/sha256"
    "fmt"
    "strings"
    "testing"
)

// Reference only: a native locator and an ancestry claim cannot confer
// semantic authority or prove that a live provider possesses the object.
type Observation struct {
    Tenant, Scope, Source, NativeID, Ancestry, Digest, Status, SourceRevision string
    AuthEpoch uint64
}
type Ledger struct {
    observed map[string]Observation
    quarantine map[string]bool
    currentEpoch map[string]uint64
}
func newLedger() *Ledger { return &Ledger{map[string]Observation{},map[string]bool{},map[string]uint64{}} }
func root(o Observation) string { return strings.Join([]string{o.Tenant,o.Scope,o.Source,o.NativeID},"\x00") }
func authority(o Observation) string { return o.Tenant+"\x00"+o.Scope }
func (l *Ledger) setEpoch(tenant,scope string,epoch uint64) {
    k:=tenant+"\x00"+scope
    if epoch>l.currentEpoch[k] {l.currentEpoch[k]=epoch}
}
func (l *Ledger) admit(o Observation) error {
    if o.Tenant==""||o.Scope==""||o.Source==""||o.NativeID==""||o.SourceRevision=="" {return fmt.Errorf("missing scoped source identity")}
    if o.AuthEpoch!=l.currentEpoch[authority(o)] {return fmt.Errorf("stale or future authorization epoch")}
    if o.Status!="present"&&o.Status!="deleted"&&o.Status!="inaccessible" {return fmt.Errorf("unknown status")}
    if o.Status=="present"&&o.Digest=="" {return fmt.Errorf("present without verified digest")}
    k:=root(o)
    if l.quarantine[k] {return fmt.Errorf("source binding remains quarantined")}
    if old,ok:=l.observed[k];ok&&old.SourceRevision==o.SourceRevision&&(old.Digest!=o.Digest||old.Status!=o.Status) {
        l.quarantine[k]=true
        return fmt.Errorf("same source revision gives incompatible bindings")
    }
    l.observed[k]=o
    return nil
}
func digest(s string) string { return fmt.Sprintf("%x",sha256.Sum256([]byte(s))) }

// Unknown source ancestry may be shown as evidence, but must not be used
// as an independent affirmative vote for a matching object digest.
func support(observations []Observation,targetDigest string)(independent,uncertain int){
    ancestors:=map[string]bool{}
    for _,o:=range observations {
        if o.Status!="present"||o.Digest!=targetDigest {continue}
        if o.Ancestry==""||o.Ancestry=="unknown" {uncertain++;continue}
        ancestors[o.Ancestry]=true
    }
    return len(ancestors),uncertain
}
func TestSyndicatedCopiesAndUncertainAncestry(t *testing.T) {
    d:=digest("synthetic multilingual artifact")
    items:=[]Observation{
        {Source:"feed-a",Ancestry:"publisher:alpha",Digest:d,Status:"present"},
        {Source:"feed-b",Ancestry:"publisher:alpha",Digest:d,Status:"present"},
        {Source:"nntp-bridge",Ancestry:"publisher:alpha",Digest:d,Status:"present"},
        {Source:"catalog-c",Ancestry:"publisher:beta",Digest:d,Status:"present"},
        {Source:"unknown-mirror",Ancestry:"unknown",Digest:d,Status:"present"},
        {Source:"title-collision",Ancestry:"publisher:gamma",Digest:digest("other bytes"),Status:"present"},
    }
    votes,unknown:=support(items,d)
    if votes!=2||unknown!=1 {t.Fatalf("independent=%d uncertain=%d; copied votes inflated",votes,unknown)}
    t.Logf("FCDE_IDENTITY_ANCESTRY_PASS raw_records=%d independently_supported=%d uncertain=%d",len(items),votes,unknown)
}
func TestCrossEpochConflictQuarantineAndTenantIsolation(t *testing.T){
    l:=newLedger();l.setEpoch("tenant-1","publication",1)
    orig:=Observation{Tenant:"tenant-1",Scope:"publication",Source:"catalog-x",NativeID:"urn:work:123",Ancestry:"publisher:alpha",Digest:digest("v1"),Status:"present",SourceRevision:"revision-1",AuthEpoch:1}
    if err:=l.admit(orig);err!=nil {t.Fatal(err)}
    contradictory:=orig;contradictory.Digest=digest("forged")
    if err:=l.admit(contradictory);err==nil {t.Fatal("same-revision contradictory bytes accepted")}
    l.setEpoch("tenant-1","publication",2)
    afterGrant:=contradictory;afterGrant.AuthEpoch=2;afterGrant.SourceRevision="revision-2"
    if err:=l.admit(afterGrant);err==nil {t.Fatal("authorization renewal cleared conflict quarantine")}
    if err:=l.admit(orig);err==nil {t.Fatal("stale epoch accepted")}
    l.setEpoch("tenant-2","publication",1)
    other:=orig;other.Tenant="tenant-2"
    if err:=l.admit(other);err!=nil {t.Fatalf("cross-tenant contamination: %v",err)}
    t.Log("FCDE_CROSS_EPOCH_CONFLICT_FENCE_PASS")
}
func TestCoverageStatusIsNotAvailability(t *testing.T){
    l:=newLedger();l.setEpoch("t","s",1)
    for _,s:=range []string{"present","deleted","inaccessible"}{
        o:=Observation{Tenant:"t",Scope:"s",Source:"source-x",NativeID:s,SourceRevision:"1",AuthEpoch:1,Status:s}
        if s=="present" {o.Digest=digest("bytes")}
        if err:=l.admit(o);err!=nil {t.Fatal(err)}
    }
    if len(l.observed)!=3 {t.Fatalf("states collapsed: %v",l.observed)}
    if _,ok:=l.observed[root(Observation{Tenant:"t",Scope:"s",Source:"source-x",NativeID:"missing"})];ok {t.Fatal("missing synthesized as deletion")}
    t.Log("FCDE_SOURCE_STATE_SEPARATION_PASS")
}
func TestNNTPArticleNumberNotGlobalIdentity(t *testing.T){
    msgid:="<synthetic@invalid.example>"
    a:=Observation{NativeID:"group-a:2",Ancestry:"nntp-msgid:"+msgid,Digest:digest("hello"),Status:"present"}
    b:=Observation{NativeID:"group-b:12",Ancestry:"nntp-msgid:"+msgid,Digest:a.Digest,Status:"present"}
    independent,_:=support([]Observation{a,b},a.Digest)
    if independent!=1 {t.Fatalf("crosspost counted as multiple publishers: %d",independent)}
    t.Log("FCDE_NNTP_CROSSPOST_IDENTITY_PASS")
}
