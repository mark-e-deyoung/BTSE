//go:build linux

// Package runtime provides an experimental local-only BTSE task service.
// No production deployment is authorized; the external HLIB identity and
// current-grant adapters must be supplied by the owning integration.
// There is NO token fixture, credential issuer, gateway or peer actor here.
package runtime
import(
 "context"
 "encoding/json"
 "errors"
 "net"
 "net/http"
 "os"
 "path/filepath"
 "sync"
 "syscall"
 "time"
 task "../../r26/task"
)
var (
 ErrAuthority=errors.New("R41 external identity and grant authority required")
 ErrPrivate=errors.New("R41 private owned runtime directory required")
 ErrOccupied=errors.New("R41 control socket already exists")
)
type Service struct {
 mu sync.Mutex
 socket string
 owner *task.ExclusiveWorker
 server *http.Server
 listener net.Listener
 inode os.FileInfo
 closed bool
}
func Start(dir string,auth task.RequestAuthenticator,grant task.Admission)(*Service,error){
 if auth==nil||grant==nil{return nil,ErrAuthority}
 if dir==""||!filepath.IsAbs(dir){return nil,ErrPrivate}
 info,err:=os.Lstat(dir)
 if err!=nil||!info.IsDir()||info.Mode().Perm()&0077!=0{return nil,ErrPrivate}
 if stat,ok:=info.Sys().(*syscall.Stat_t);!ok||stat.Uid!=uint32(os.Geteuid()){
  return nil,ErrPrivate
 }
 path:=filepath.Join(dir,"btse.sock")
 if _,err:=os.Lstat(path);err==nil{return nil,ErrOccupied
 }else if !errors.Is(err,os.ErrNotExist){return nil,err}
 owner,err:=task.OpenExclusiveWorker(dir)
 if err!=nil{return nil,err}
 api,err:=task.NewLockedTaskAPI(owner,auth,grant)
 if err!=nil{_ =owner.Close();return nil,err}
 listener,err:=net.Listen("unix",path)
 if err!=nil{_ =owner.Close();return nil,err}
 if err=os.Chmod(path,0600);err!=nil{
  _=listener.Close();_=os.Remove(path);_=owner.Close();return nil,err
 }
 inode,err:=os.Lstat(path)
 if err!=nil||inode.Mode()&os.ModeSocket==0||inode.Mode().Perm()&0077!=0{
  _=listener.Close();_=os.Remove(path);_=owner.Close();return nil,ErrPrivate
 }
 mux:=http.NewServeMux()
 mux.HandleFunc("/healthz",func(w http.ResponseWriter,r *http.Request){
  if r.Method!="GET"{w.WriteHeader(405);return}
  w.Header().Set("Content-Type","application/json")
  w.Header().Set("Cache-Control","no-store")
  _=json.NewEncoder(w).Encode(map[string]any{
   "status":"RUNNING_LOCAL_CONTROL_ONLY",
   "external_authority_adapter":"INJECTED_NOT_NATIVE_HLIB_ATTESTED",
   "acquisition_api":false,
   "production_ready":false,
  })
 })
 mux.Handle("/",api.Handler())
 srv:=&http.Server{
  Handler:mux,ReadHeaderTimeout:2*time.Second,ReadTimeout:4*time.Second,
  WriteTimeout:4*time.Second,IdleTimeout:5*time.Second,MaxHeaderBytes:8192,
 }
 s:=&Service{socket:path,owner:owner,server:srv,listener:listener,inode:inode}
 go func(){_ =srv.Serve(listener)}()
 return s,nil
}
func(s *Service)SocketPath()string{if s==nil{return ""};return s.socket}
func(s *Service)Close()error{
 if s==nil{return nil}
 s.mu.Lock();defer s.mu.Unlock()
 if s.closed{return nil}
 s.closed=true
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second)
 defer cancel()
 _=s.server.Shutdown(ctx)
 _=s.listener.Close()
 if current,err:=os.Lstat(s.socket);err==nil && os.SameFile(s.inode,current){
  // In a 0700 owned directory, cleanup only the exact created socket inode.
  _=os.Remove(s.socket)
 }
 return s.owner.Close()
}
