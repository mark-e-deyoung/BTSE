// R66: synthetic-only CLI bridge to the EXISTING R26 Go journal.
// Never a production grant, HLIB adapter, scheduler or native executor.
package main

import (
 "bytes"
 "crypto/sha1"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"
 "syscall"
 task "../../r26/task"
)
const schema="btse-r66-hosted-journal-bridge/v1"
const maxBytes=8<<20
var refused=errors.New("R66_SYNTHETIC_CONTRACT_REFUSED")
type fileEntry struct {
 Name string `json:"name"`
 Bytes int64 `json:"bytes"`
 SHA256 string `json:"sha256"`
}
type manifest struct {
 Schema string `json:"schema"`
 InfoSHA1 string `json:"info_sha1"`
 InfoSHA256 string `json:"info_sha256"`
 PieceLength int64 `json:"piece_length"`
 PieceSHA1 []string `json:"piece_sha1"`
 TotalBytes int64 `json:"total_bytes"`
 Files []fileEntry `json:"files"`
 GeneratedOnly bool `json:"generated_only"`
}
type response struct {
 Schema string `json:"schema"`
 Classification string `json:"classification"`
 Operation string `json:"operation"`
 State string `json:"state"`
 Attempt uint64 `json:"attempt"`
 VerifiedBytes int64 `json:"verified_bytes"`
 Digest string `json:"digest,omitempty"`
 SyntheticOnly bool `json:"synthetic_only"`
 NativeExecuted bool `json:"native_executed"`
 AuthorityAdmitted bool `json:"authority_admitted"`
 AutoRetryAuthorized bool `json:"auto_retry_authorized"`
}
func validHex(s string,n int)bool{
 if len(s)!=n{return false}
 for _,c:=range s{if !((c>='0'&&c<='9')||(c>='a'&&c<='f')){return false}}
 return true
}
func safeName(s string)bool{
 if len(s)==0||len(s)>160||strings.ContainsAny(s,"\\:")||strings.HasPrefix(s,"/"){return false}
 for _,part:=range strings.Split(s,"/"){
  if len(part)<1||len(part)>64||part=="."||part==".."||strings.HasPrefix(part,".")||strings.HasSuffix(part,".")||strings.HasSuffix(part," "){return false}
  for _,c:=range part{if !((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-'){return false}}
 }
 return true
}
func normalFile(path string)error{
 st,err:=os.Lstat(path)
 if err!=nil||!st.Mode().IsRegular()||st.Mode()&os.ModeSymlink!=0{return refused}
 return nil
}
func checkedDir(path string)error{
 st,err:=os.Lstat(path)
 if err!=nil||!st.IsDir()||st.Mode()&os.ModeSymlink!=0{return refused}
 return nil
}
func readManifest(path string)(manifest,string,error){
 var m manifest
 if !filepath.IsAbs(path)||normalFile(path)!=nil{return m,"",refused}
 st,_:=os.Stat(path)
 if st.Size()<=0||st.Size()>32768{return m,"",refused}
 raw,err:=os.ReadFile(path);if err!=nil{return m,"",refused}
 dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
 if dec.Decode(&m)!=nil{return m,"",refused}
 var trailing any
 if dec.Decode(&trailing)!=io.EOF{return m,"",refused}
 if m.Schema!="btse-r65-generated-manifest/v1"||!m.GeneratedOnly||
    !validHex(m.InfoSHA1,40)||!validHex(m.InfoSHA256,64)||
    m.PieceLength<4096||m.PieceLength>1<<20||
    m.TotalBytes<1||m.TotalBytes>maxBytes||
    len(m.Files)<1||len(m.Files)>8{return m,"",refused}
 seen:=map[string]bool{}
 total:=int64(0)
 for _,f:=range m.Files {
  if !safeName(f.Name)||seen[f.Name]||f.Bytes<1||f.Bytes>maxBytes||!validHex(f.SHA256,64){return m,"",refused}
  seen[f.Name]=true
  total+=f.Bytes
 }
 if total!=m.TotalBytes||len(m.PieceSHA1)!=int((total+m.PieceLength-1)/m.PieceLength){return m,"",refused}
 for _,p:=range m.PieceSHA1{if !validHex(p,40){return m,"",refused}}
 h:=sha256.Sum256(raw)
 return m,hex.EncodeToString(h[:]),nil
}
func verifyStage(root string,m manifest)([]byte,error){
 if !filepath.IsAbs(root)||checkedDir(root)!=nil{return nil,refused}
 real,err:=filepath.EvalSymlinks(root)
 if err!=nil||real!=filepath.Clean(root){return nil,refused}
 if checkedDir(filepath.Join(root,"generated"))!=nil{return nil,refused}
 expected:=map[string]bool{}
 all:=make([]byte,0,m.TotalBytes)
 for _,entry:=range m.Files{
  p:=filepath.Join(root,"generated",filepath.FromSlash(entry.Name))
  for dir:=filepath.Dir(p);dir!=root;dir=filepath.Dir(dir){
   if checkedDir(dir)!=nil{return nil,refused}
   if dir==filepath.Dir(dir){return nil,refused}
  }
  if normalFile(p)!=nil{return nil,refused}
  data,err:=os.ReadFile(p)
  if err!=nil||int64(len(data))!=entry.Bytes{return nil,refused}
  h:=sha256.Sum256(data)
  if hex.EncodeToString(h[:])!=entry.SHA256{return nil,refused}
  all=append(all,data...)
  expected[p]=true
 }
 unexpected:=false
 err=filepath.Walk(root,func(p string,info os.FileInfo,e error)error{
  if e!=nil{return e}
  if info.Mode()&os.ModeSymlink!=0{return refused}
  if !info.IsDir()&&!expected[p]{unexpected=true;return refused}
  return nil
 })
 if err!=nil||unexpected||int64(len(all))!=m.TotalBytes{return nil,refused}
 for i,correct:=range m.PieceSHA1 {
  from:=int64(i)*m.PieceLength
  to:=from+m.PieceLength
  if to>int64(len(all)){to=int64(len(all))}
  h:=sha1.Sum(all[from:to])
  if hex.EncodeToString(h[:])!=correct{return nil,refused}
 }
 return all,nil
}
func lockState(dir string)(func(),error){
    real,err:=filepath.EvalSymlinks(dir)
    if err!=nil||real!=filepath.Clean(dir){return nil,refused}
    lockPath:=filepath.Join(dir,".btse-r66.lock")
    fd,err:=syscall.Open(lockPath,syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW,0600)
    if err!=nil{return nil,refused}
    if syscall.Flock(fd,syscall.LOCK_EX|syscall.LOCK_NB)!=nil{
        syscall.Close(fd);return nil,refused
    }
    return func(){_ =syscall.Flock(fd,syscall.LOCK_UN);_ =syscall.Close(fd)},nil
}
func scope(m manifest,epoch uint64)task.Scope{
 return task.Scope{Subject:"R66-SYNTHETIC-OWNER",Target:m.InfoSHA1,
  Manifest:"sha256:"+m.InfoSHA256,Access:"generated-public-fixture",
  Grant:"R66-SYNTHETIC-NOT-HLIB",Epoch:epoch}
}
func run(op,dir,manifestPath,stage,request string,epoch,attempt uint64)(response,error){
 r:=response{Schema:schema,Classification:"HOSTED_SYNTHETIC_TASK_JOURNAL_NOT_NATIVE",
  Operation:op,SyntheticOnly:true}
 if os.Getenv("BTSE_R66_GENERATED_ONLY")!="1"||!filepath.IsAbs(dir)||
   checkedDir(dir)!=nil||len(request)<1||len(request)>64||epoch==0{return r,refused}
 for _,c:=range request{if !((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_'){return r,refused}}
 m,planHash,err:=readManifest(manifestPath);if err!=nil{return r,err}
 unlock,err:=lockState(dir);if err!=nil{return r,err}
 defer unlock()
 spec:=task.Spec{Scope:scope(m,epoch),RequestID:request,PlanHash:planHash,HardBytes:m.TotalBytes}
 store,err:=task.Open(dir);if err!=nil{return r,err}
 switch op{
 case "prepare":
  if err=store.Grant(spec.Scope);err!=nil{return r,err}
  var rec task.Record
  rec,err=store.Submit(spec);if err!=nil{return r,err}
  r.State=rec.State;r.Attempt=rec.Attempt
 case "claim":
  r.Attempt,err=store.Claim(spec);if err!=nil{return r,err}
  r.State="RUNNING"
 case "status":
  var rec task.Record
  rec,err=store.Status(spec);if err!=nil{return r,err}
  r.State=rec.State;r.Attempt=rec.Attempt;r.VerifiedBytes=rec.ChargedBytes;r.Digest=rec.Digest
 case "finish":
  if attempt<1{return r,refused}
  var data []byte
  data,err=verifyStage(stage,m);if err!=nil{return r,err}
  // R26 independently fences authority, exact task spec, attempt and state
  // before committing the independently verified staged payload bytes.
  err=store.Finish(spec,attempt,data,int64(len(data)));if err!=nil{return r,err}
  r.State="VERIFIED";r.Attempt=attempt;r.VerifiedBytes=int64(len(data))
  h:=sha256.Sum256(data);r.Digest=hex.EncodeToString(h[:])
 case "cancel":
  err=store.Cancel(spec);if err!=nil{return r,err}
  r.State="CANCELLED"
 case "recover-exclusive":
  err=store.RecoverExclusive();if err!=nil{return r,err}
  rec,e:=store.Status(spec);if e!=nil{return r,e}
  r.State=rec.State;r.Attempt=rec.Attempt
 case "rotate":
  // Deliberately only an INCREASED synthetic fixture epoch may be used.
  // Existing older running/queued tasks are moved to REVOKED by R26.
  err=store.Grant(spec.Scope);if err!=nil{return r,err}
  r.State="SYNTHETIC_EPOCH_RECORDED"
 default:return r,refused
 }
 return r,nil
}
func main(){
 op:=flag.String("op","","prepare|claim|status|finish|cancel|recover-exclusive|rotate")
 dir:=flag.String("state-dir","","Preexisting disposable absolute state directory")
 mf:=flag.String("manifest","","Absolute path to generated fixture manifest JSON")
 st:=flag.String("stage","","Absolute path to owned stage for finish")
 req:=flag.String("request","r66-fixture","Synthetic task identifier")
 epoch:=flag.Uint64("epoch",1,"Synthetic local fixture epoch; not an HLIB grant")
 attempt:=flag.Uint64("attempt",0,"Exact claimed R26 attempt, required for finish")
 flag.Parse()
 r,err:=run(*op,*dir,*mf,*st,*req,*epoch,*attempt)
 if err!=nil{fmt.Fprintln(os.Stderr,"R66_RECONCILE_OR_REFUSE");os.Exit(2)}
 if err=json.NewEncoder(os.Stdout).Encode(r);err!=nil{fmt.Fprintln(os.Stderr,"R66_RECEIPT_OUTPUT_REFUSED");os.Exit(2)}
}
