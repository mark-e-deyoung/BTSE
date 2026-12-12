package main

// Offline, digest-bound fixture ingress. This is NOT a native transport or an
// admission/authority implementation. It never unpacks or executes payloads.
import (
    "crypto/sha256"
    "encoding/hex"
    "encoding/json"
    "errors"
    "flag"
    "fmt"
    "io"
    "os"
    "path/filepath"
    "syscall"
)

const schema = "btse-r62-hosted-ingress/v1"
const maxAllowed int64 = 16 << 20

type Receipt struct {
    Schema string `json:"schema"`
    Classification string `json:"classification"`
    Attempt string `json:"attempt"`
    SHA256 string `json:"sha256"`
    ManifestSHA256 string `json:"manifest_sha256"`
    Bytes int64 `json:"bytes"`
    Idempotent bool `json:"idempotent"`
    NativeExecuted bool `json:"native_executed"`
    ProviderAdmitted bool `json:"provider_admitted"`
    ApplyAuthorized bool `json:"apply_authorized"`
}

func fail(code string) error { return errors.New(code) }

func validHex(s string) bool {
    if len(s) != 64 { return false }
    for i := range s { if !((s[i]>='0'&&s[i]<='9')||(s[i]>='a'&&s[i]<='f')) { return false } }
    return true
}
func validAttempt(s string) bool {
    if len(s) < 1 || len(s) > 64 { return false }
    for i := range s {
        c := s[i]
        if !((c>='a'&&c<='z')||(c>='0'&&c<='9')||(i>0&&(c=='-'||c=='_'))) { return false }
    }
    return true
}
func isDir(path string) error {
    st, err := os.Lstat(path)
    if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() { return fail("WORKSPACE_DIRECTORY_REFUSED") }
    return nil
}
func regular(path string) (os.FileInfo, error) {
    st, err := os.Lstat(path)
    if err != nil || !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 { return nil, fail("NOT_REGULAR_FILE") }
    return st,nil
}
func pathname(workspace, attempt string, createParent bool) (string,error) {
    if !filepath.IsAbs(workspace) || !validAttempt(attempt) { return "",fail("BAD_WORKSPACE_OR_ATTEMPT") }
    if err:=isDir(workspace);err!=nil { return "",err }
    real,err:=filepath.EvalSymlinks(workspace)
    if err!=nil || real!=filepath.Clean(workspace) {return "",fail("WORKSPACE_ANCESTOR_SYMLINK_REFUSED")}
    parent:=filepath.Join(workspace,"attempts")
    if createParent {
        if err:=os.Mkdir(parent,0700); err!=nil && !os.IsExist(err) { return "",fail("ATTEMPTS_CREATE_REFUSED") }
    }
    if err:=isDir(parent);err!=nil {
        if !createParent {
            if _,statErr:=os.Lstat(parent);os.IsNotExist(statErr) {return "",fail("MISSING_ATTEMPT")}
        }
        return "",err
    }
    return filepath.Join(parent,"attempt-"+attempt),nil
}
func digestPath(path string) (string,int64,error) {
    st,err:=regular(path);if err!=nil {return "",0,err}
    f,err:=os.Open(path);if err!=nil {return "",0,fail("READBACK_OPEN_REFUSED")};defer f.Close()
    h:=sha256.New()
    n,err:=io.Copy(h,io.LimitReader(f,maxAllowed+1))
    if err!=nil || n!=st.Size() || n>maxAllowed {return "",0,fail("READBACK_SIZE_REFUSED")}
    return hex.EncodeToString(h.Sum(nil)),n,nil
}
func verified(path,attempt,expected,manifest string,limit int64)(Receipt,error) {
    var r Receipt
    if err:=isDir(path);err!=nil{return r,fail("EXISTING_ATTEMPT_INVALID")}
    blob:=filepath.Join(path,"blob.bin")
    metadata:=filepath.Join(path,"receipt.json")
    st,err:=regular(metadata);if err!=nil || st.Size()>2048 || st.Size()<=0 {return r,fail("RECEIPT_INVALID")}
    f,err:=os.Open(metadata);if err!=nil{return r,fail("RECEIPT_INVALID")}
    d:=json.NewDecoder(io.LimitReader(f,2049));d.DisallowUnknownFields()
    decErr:=d.Decode(&r)
    var more any
    trailing:=d.Decode(&more)
    f.Close()
    if decErr!=nil || trailing!=io.EOF {return r,fail("RECEIPT_INVALID")}
    if r.Schema!=schema || r.Classification!="HOSTED_FIXTURE_ONLY" || r.Attempt!=attempt ||
        r.SHA256!=expected || r.ManifestSHA256!=manifest || r.Bytes<=0 || r.Bytes>limit ||
        r.NativeExecuted || r.ProviderAdmitted || r.ApplyAuthorized || r.Idempotent {
        return r,fail("RECEIPT_BINDING_REFUSED")
    }
    actual,n,err:=digestPath(blob)
    if err!=nil || actual!=expected || n!=r.Bytes {return r,fail("READBACK_MISMATCH")}
    r.Idempotent=true
    return r,nil
}
func ingest(source,workspace,attempt,expected,manifest string,limit int64,verifyOnly bool)(Receipt,error) {
    var empty Receipt
    if !validHex(expected) {return empty,fail("BAD_DIGEST")}
    if !validHex(manifest) {return empty,fail("BAD_MANIFEST")}
    if limit<=0 || limit>maxAllowed {return empty,fail("INVALID_BUDGET")}
    if !validAttempt(attempt) {return empty,fail("INVALID_ATTEMPT")}
    final,err:=pathname(workspace,attempt,!verifyOnly);if err!=nil {return empty,err}
    if _,err=os.Lstat(final);err==nil {
        return verified(final,attempt,expected,manifest,limit)
    } else if !os.IsNotExist(err) {return empty,fail("ATTEMPT_STAT_REFUSED")}
    if verifyOnly {return empty,fail("MISSING_ATTEMPT")}
    if !filepath.IsAbs(source) {return empty,fail("SOURCE_MUST_BE_ABSOLUTE")}
    st,err:=regular(source)
    if err!=nil {return empty,fail("SOURCE_NOT_REGULAR")}
    if st.Size()<=0 || st.Size()>limit {return empty,fail("SOURCE_SIZE_REFUSED")}
    // O_NOFOLLOW binds to the opened inode; an already-open source is never
    // reopened for copy, and hash/size are independently checked after copy.
    fd,err:=syscall.Open(source,syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW,0)
    if err!=nil {return empty,fail("SOURCE_OPEN_REFUSED")}
    in:=os.NewFile(uintptr(fd),"source")
    defer in.Close()
    opened,err:=in.Stat();if err!=nil || !opened.Mode().IsRegular() || opened.Size()!=st.Size() {
        return empty,fail("SOURCE_CHANGED")
    }
    stage,err:=os.MkdirTemp(filepath.Dir(final),".btse-stage-")
    if err!=nil {return empty,fail("STAGING_REFUSED")}
    defer os.RemoveAll(stage)
    blob:=filepath.Join(stage,"blob.bin")
    out,err:=os.OpenFile(blob,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
    if err!=nil {return empty,fail("STAGING_REFUSED")}
    h:=sha256.New()
    n,copyErr:=io.Copy(io.MultiWriter(out,h),io.LimitReader(in,limit+1))
    syncErr:=out.Sync();closeErr:=out.Close()
    if copyErr!=nil || syncErr!=nil || closeErr!=nil || n==0 || n>limit || n!=opened.Size() {return empty,fail("SOURCE_COPY_REFUSED")}
    if hex.EncodeToString(h.Sum(nil))!=expected {return empty,fail("DIGEST_MISMATCH")}
    r:=Receipt{Schema:schema,Classification:"HOSTED_FIXTURE_ONLY",Attempt:attempt,
        SHA256:expected,ManifestSHA256:manifest,Bytes:n}
    data,err:=json.MarshalIndent(r,"","  ");if err!=nil{return empty,fail("RECEIPT_SERIALIZATION_REFUSED")}
    metadata:=filepath.Join(stage,"receipt.json")
    if err=os.WriteFile(metadata,append(data,'\n'),0600);err!=nil{return empty,fail("RECEIPT_WRITE_REFUSED")}
    if err=os.Rename(stage,final);err!=nil {
        // A concurrent writer may have won. Only an independently matching
        // readback is idempotent; an incompatible attempt must be refused.
        if _,statErr:=os.Lstat(final);statErr==nil {return verified(final,attempt,expected,manifest,limit)}
        return empty,fail("ATTEMPT_COMMIT_REFUSED")
    }
    checked,err:=verified(final,attempt,expected,manifest,limit)
    if err!=nil{return empty,err}
    checked.Idempotent=false
    return checked,nil
}
func main() {
    source:=flag.String("source","","Absolute synthetic input file (never executed)")
    workspace:=flag.String("workspace","","Existing, owned absolute fixture workspace")
    attempt:=flag.String("attempt","","Bounded synthetic attempt label")
    expected:=flag.String("sha256","","Expected exact lower-case SHA-256")
    manifest:=flag.String("manifest-sha256","","Expected exact bound synthetic manifest SHA-256")
    limit:=flag.Int64("max-bytes",8<<20,"Finite upper bound, <=16 MiB")
    verify:=flag.Bool("verify-only",false,"Independent readback, no content ingestion")
    flag.Parse()
    r,err:=ingest(*source,*workspace,*attempt,*expected,*manifest,*limit,*verify)
    if err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(2)}
    encoder:=json.NewEncoder(os.Stdout);encoder.SetIndent("","  ")
    if err=encoder.Encode(r);err!=nil {fmt.Fprintln(os.Stderr,"RECEIPT_OUTPUT_REFUSED");os.Exit(2)}
}
