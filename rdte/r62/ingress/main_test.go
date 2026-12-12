package main

import (
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "os"
    "path/filepath"
    "strings"
    "sync"
    "testing"
)

const syntheticManifest = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

func fixture(t *testing.T, data []byte) (string,string,string) {
    t.Helper()
    root:=t.TempDir()
    src:=filepath.Join(root,"input.tar")
    workspace:=filepath.Join(root,"owned")
    if err:=os.Mkdir(workspace,0700);err!=nil {t.Fatal(err)}
    if err:=os.WriteFile(src,data,0600);err!=nil {t.Fatal(err)}
    sum:=sha256.Sum256(data)
    return src,workspace,hex.EncodeToString(sum[:])
}
func assertCode(t *testing.T, err error, code string) {
    t.Helper()
    if err==nil || err.Error()!=code {t.Fatalf("expected %s, got %v",code,err)}
}
func TestRoundtripIndependentReadbackAndReplay(t *testing.T) {
    src,workspace,digest:=fixture(t,[]byte("synthetic-TAR-without-execution-0001"))
    first,err:=ingest(src,workspace,"r62a",digest,syntheticManifest,1024,false)
    if err!=nil {t.Fatal(err)}
    if first.Idempotent || first.Bytes!=int64(len("synthetic-TAR-without-execution-0001")) {
        t.Fatalf("first receipt incorrect: %+v",first)
    }
    if first.ManifestSHA256!=syntheticManifest {t.Fatal("manifest not bound")}
    if first.Schema!=schema || first.Classification!="HOSTED_FIXTURE_ONLY" ||
        first.NativeExecuted || first.ProviderAdmitted || first.ApplyAuthorized {
        t.Fatalf("scope/authority widened: %+v",first)
    }
    independently,err:=ingest("",workspace,"r62a",digest,syntheticManifest,1024,true)
    if err!=nil || !independently.Idempotent || independently.Bytes!=first.Bytes {
        t.Fatalf("independent readback: %+v %v",independently,err)
    }
    again,err:=ingest(src,workspace,"r62a",digest,syntheticManifest,1024,false)
    if err!=nil || !again.Idempotent {t.Fatalf("replay: %+v %v",again,err)}
    blob,err:=os.ReadFile(filepath.Join(workspace,"attempts","attempt-r62a","blob.bin"))
    if err!=nil || string(blob)!="synthetic-TAR-without-execution-0001" {t.Fatal("retained bytes not equal source")}
}
func TestDigestMismatchDoesNotCommit(t *testing.T) {
    src,workspace,_:=fixture(t,[]byte("synthetic-input"))
    _,err:=ingest(src,workspace,"wrong",strings.Repeat("a",64),syntheticManifest,1024,false)
    assertCode(t,err,"DIGEST_MISMATCH")
    _,err=os.Stat(filepath.Join(workspace,"attempts","attempt-wrong"))
    if !os.IsNotExist(err) {t.Fatalf("partial attempt committed: %v",err)}
}
func TestOversizeAndInvalidArguments(t *testing.T) {
    src,workspace,digest:=fixture(t,[]byte("large-input"))
    cases:=[]struct{ attempt,digest string; budget int64; code string }{
        {"ok",digest,3,"SOURCE_SIZE_REFUSED"},
        {"ok",digest,0,"INVALID_BUDGET"},
        {"ok",digest,maxAllowed+1,"INVALID_BUDGET"},
        {"../../escape",digest,1024,"INVALID_ATTEMPT"},
        {"Upper",digest,1024,"INVALID_ATTEMPT"},
        {"ok",strings.ToUpper(digest),1024,"BAD_DIGEST"},
    }
    for _,c:=range cases {
        _,err:=ingest(src,workspace,c.attempt,c.digest,syntheticManifest,c.budget,false)
        assertCode(t,err,c.code)
    }
}
func TestSymlinkSourceAndWorkspaceRefused(t *testing.T) {
    src,workspace,digest:=fixture(t,[]byte("source"))
    alias:=filepath.Join(t.TempDir(),"alias")
    if err:=os.Symlink(src,alias);err!=nil {t.Fatal(err)}
    _,err:=ingest(alias,workspace,"alias",digest,syntheticManifest,1024,false)
    assertCode(t,err,"SOURCE_NOT_REGULAR")
    linked:=filepath.Join(t.TempDir(),"linkedworkspace")
    if err:=os.Symlink(workspace,linked);err!=nil {t.Fatal(err)}
    _,err=ingest(src,linked,"alias",digest,syntheticManifest,1024,false)
    assertCode(t,err,"WORKSPACE_DIRECTORY_REFUSED")
}
func TestTamperReadbackAndAttemptCollisionRefused(t *testing.T) {
    src,workspace,digest:=fixture(t,[]byte("first-immutable-input"))
    if _,err:=ingest(src,workspace,"same",digest,syntheticManifest,1024,false);err!=nil {t.Fatal(err)}
    newSrc:=filepath.Join(filepath.Dir(src),"different.tar")
    if err:=os.WriteFile(newSrc,[]byte("second"),0600);err!=nil {t.Fatal(err)}
    h:=sha256.Sum256([]byte("second"))
    _,err:=ingest(newSrc,workspace,"same",hex.EncodeToString(h[:]),syntheticManifest,1024,false)
    assertCode(t,err,"RECEIPT_BINDING_REFUSED")
    blob:=filepath.Join(workspace,"attempts","attempt-same","blob.bin")
    if err:=os.WriteFile(blob,[]byte("corrupt"),0600);err!=nil {t.Fatal(err)}
    _,err=ingest("",workspace,"same",digest,syntheticManifest,1024,true)
    assertCode(t,err,"READBACK_MISMATCH")
}
func TestSymlinkLedgerAndReceiptMutationRefused(t *testing.T) {
    src,workspace,digest:=fixture(t,[]byte("contents"))
    if _,err:=ingest(src,workspace,"ledger",digest,syntheticManifest,1024,false);err!=nil {t.Fatal(err)}
    folder:=filepath.Join(workspace,"attempts","attempt-ledger")
    receipt:=filepath.Join(folder,"receipt.json")
    raw,err:=os.ReadFile(receipt);if err!=nil {t.Fatal(err)}
    var r Receipt
    if err=json.Unmarshal(raw,&r);err!=nil {t.Fatal(err)}
    r.ApplyAuthorized=true
    poisoned,_:=json.Marshal(r)
    if err=os.WriteFile(receipt,poisoned,0600);err!=nil {t.Fatal(err)}
    _,err=ingest("",workspace,"ledger",digest,syntheticManifest,1024,true)
    assertCode(t,err,"RECEIPT_BINDING_REFUSED")
    if err=os.Remove(receipt);err!=nil {t.Fatal(err)}
    if err=os.Symlink(src,receipt);err!=nil {t.Fatal(err)}
    _,err=ingest("",workspace,"ledger",digest,syntheticManifest,1024,true)
    assertCode(t,err,"RECEIPT_INVALID")
}
func TestConcurrentWriterSingleMaterialization(t *testing.T) {
    src,workspace,digest:=fixture(t,[]byte(strings.Repeat("x",8192)))
    const workers=12
    var wg sync.WaitGroup
    wg.Add(workers)
    outcomes:=make(chan error,workers)
    initial:=make(chan bool,workers)
    for i:=0;i<workers;i++ {go func() {
        defer wg.Done()
        r,err:=ingest(src,workspace,"parallel",digest,syntheticManifest,8192,false)
        if err==nil {initial<- !r.Idempotent}
        outcomes<-err
    }()}
    wg.Wait();close(outcomes);close(initial)
    for err:=range outcomes {if err!=nil {t.Fatalf("concurrent ingress failed: %v",err)}}
    first:=0
    for v:=range initial {if v {first++}}
    if first!=1 {t.Fatalf("expected exactly one materializing writer, saw %d",first)}
    entries,err:=os.ReadDir(filepath.Join(workspace,"attempts"))
    if err!=nil || len(entries)!=1 || entries[0].Name()!="attempt-parallel" {
        t.Fatalf("unexpected retained workspaces: %v, %v",entries,err)
    }
}
func TestMissingVerifyAndSymlinkAttemptRefused(t *testing.T) {
    src,workspace,digest:=fixture(t,[]byte("xx"))
    _,err:=ingest("",workspace,"absent",digest,syntheticManifest,1024,true)
    assertCode(t,err,"MISSING_ATTEMPT")
    parent:=filepath.Join(workspace,"attempts")
    if err:=os.Mkdir(parent,0700);err!=nil {t.Fatal(err)}
    target:=filepath.Join(workspace,"other")
    if err:=os.Mkdir(target,0700);err!=nil {t.Fatal(err)}
    if err:=os.Symlink(target,filepath.Join(parent,"attempt-escape"));err!=nil {t.Fatal(err)}
    _,err=ingest(src,workspace,"escape",digest,syntheticManifest,1024,false)
    assertCode(t,err,"EXISTING_ATTEMPT_INVALID")
}

func TestManifestBindingConflictRefused(t *testing.T) {
    src,workspace,digest:=fixture(t,[]byte("manifest-bound"))
    if _,err:=ingest(src,workspace,"bound",digest,syntheticManifest,1024,false);err!=nil {t.Fatal(err)}
    _,err:=ingest(src,workspace,"bound",digest,strings.Repeat("d",64),1024,false)
    assertCode(t,err,"RECEIPT_BINDING_REFUSED")
    _,err=ingest("",workspace,"bound",digest,"invalid",1024,true)
    assertCode(t,err,"BAD_MANIFEST")
}
func TestVerifyOnlyDoesNotCreateWorkspaceState(t *testing.T) {
    _,workspace,digest:=fixture(t,[]byte("no-write-on-verify"))
    _,err:=ingest("",workspace,"missing",digest,syntheticManifest,1024,true)
    assertCode(t,err,"MISSING_ATTEMPT")
    _,err=os.Stat(filepath.Join(workspace,"attempts"))
    if !os.IsNotExist(err) {t.Fatalf("verify-only mutated workspace: %v",err)}
}
func TestWorkspaceAncestorSymlinkRefused(t *testing.T) {
    src,workspace,digest:=fixture(t,[]byte("source"))
    alias:=filepath.Join(t.TempDir(),"parent")
    if err:=os.Symlink(filepath.Dir(workspace),alias);err!=nil {t.Fatal(err)}
    via:=filepath.Join(alias,filepath.Base(workspace))
    _,err:=ingest(src,via,"linked",digest,syntheticManifest,1024,false)
    assertCode(t,err,"WORKSPACE_ANCESTOR_SYMLINK_REFUSED")
}
