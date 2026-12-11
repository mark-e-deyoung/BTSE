//go:build linux
package client
import(
 "context"
 "io"
 "net"
 "net/http"
 "os"
 "path/filepath"
 "syscall"
 "time"
)
func ExecuteUnix(ctx context.Context,socket string,in io.Reader,out io.Writer)(int,error){
 if !filepath.IsAbs(socket)||filepath.Base(socket)!="btse.sock"||len(socket)>106{
  return 0,ErrRefused
 }
 dir:=filepath.Dir(socket)
 parent,err:=os.Lstat(dir)
 if err!=nil||!parent.IsDir()||parent.Mode().Perm()&0077!=0{return 0,ErrRefused}
 if stat,ok:=parent.Sys().(*syscall.Stat_t);!ok||stat.Uid!=uint32(os.Geteuid()){
  return 0,ErrRefused
 }
 fi,err:=os.Lstat(socket)
 if err!=nil||fi.Mode()&os.ModeSocket==0||fi.Mode().Perm()&0077!=0{return 0,ErrRefused}
 transport:=&http.Transport{
  DisableKeepAlives:true,ForceAttemptHTTP2:false,
  DialContext:func(ctx context.Context,_,_ string)(net.Conn,error){
   return (&net.Dialer{Timeout:2*time.Second}).DialContext(ctx,"unix",socket)
  },
 }
 defer transport.CloseIdleConnections()
 c:=http.Client{Timeout:4*time.Second,Transport:transport,
  CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 return execute(ctx,"http://unix",c,in,out)
}
