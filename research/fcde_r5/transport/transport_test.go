package transport

import (
 "bytes"
 "context"
 "errors"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "net/url"
 "sync"
 "testing"
 "time"
)
var errReadCeiling=errors.New("application socket read ceiling reached")
type budget struct {mu sync.Mutex;remaining,consumed int64}
func newBudget(max int64) *budget{return &budget{remaining:max}}
func (b *budget) read(c net.Conn,p []byte)(int,error){
 b.mu.Lock();defer b.mu.Unlock()
 if b.remaining<=0 {return 0,errReadCeiling}
 if int64(len(p))>b.remaining {p=p[:int(b.remaining)]}
 n,err:=c.Read(p);b.remaining-=int64(n);b.consumed+=int64(n)
 return n,err
}
type limitedConn struct {net.Conn;b *budget}
func (l *limitedConn) Read(p []byte)(int,error){return l.b.read(l.Conn,p)}
func clientWithQuota(target string,b *budget)*http.Client {
 dialer:=&net.Dialer{Timeout:time.Second}
 tr:=&http.Transport{
  Proxy:nil,DisableKeepAlives:true,DisableCompression:true,ForceAttemptHTTP2:false,
  DialContext:func(ctx context.Context,network,addr string)(net.Conn,error){
   u,err:=url.Parse(target);if err!=nil{return nil,err}
   host,_,err:=net.SplitHostPort(addr)
   if err!=nil||net.ParseIP(host)==nil||!net.ParseIP(host).IsLoopback(){return nil,errors.New("nonloopback destination refused")}
   if target!=""&&u.Host!=addr {return nil,errors.New("unadmitted target")}
   c,err:=dialer.DialContext(ctx,network,addr);if err!=nil{return nil,err}
   return &limitedConn{c,b},nil
  },
 }
 return &http.Client{Transport:tr,Timeout:3*time.Second,CheckRedirect:func(req *http.Request,via []*http.Request)error{return errors.New("redirect requires independent admission")}}
}
func TestSocketReadBudgetIncludesHTTPHeadersAndBody(t *testing.T) {
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Header().Set("Content-Type","application/octet-stream");w.Write(bytes.Repeat([]byte("x"),64<<10))}));defer server.Close()
 b:=newBudget(4096);c:=clientWithQuota(server.URL,b)
 resp,err:=c.Get(server.URL)
 if err==nil {_,err=io.Copy(io.Discard,resp.Body);resp.Body.Close()}
 if err==nil {t.Fatal("oversized HTTP response returned as success")}
 if b.consumed!=4096 {t.Fatalf("socket-read allowance not exhausted: %d",b.consumed)}
 if b.remaining!=0 {t.Fatalf("negative allowance or phantom accounting: %d",b.remaining)}
 t.Logf("FCDE_SOCKET_READ_BUDGET_HOLD_PASS read=%d; kernel/IP-wire bytes unmeasured",b.consumed)
}
func TestSafeSmallResponseAndNoRedirect(t *testing.T) {
 good:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Write([]byte("synthetic"))}));defer good.Close()
 b:=newBudget(4096);c:=clientWithQuota(good.URL,b)
 resp,err:=c.Get(good.URL);if err!=nil {t.Fatal(err)}
 payload,err:=io.ReadAll(resp.Body);resp.Body.Close()
 if err!=nil||string(payload)!="synthetic" {t.Fatalf("small response %q %v",payload,err)}
 if b.consumed<=int64(len(payload)) {t.Fatalf("headers not counted: %d",b.consumed)}
 redirect:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Header().Set("Location","https://invalid.example/private");w.WriteHeader(http.StatusFound)}));defer redirect.Close()
 red:=clientWithQuota(redirect.URL,newBudget(4096))
 if r,err:=red.Get(redirect.URL);err==nil {r.Body.Close();t.Fatal("cross-boundary redirect accepted")}
 t.Log("FCDE_HTTP_HEADER_ACCOUNTING_AND_REDIRECT_HOLD_PASS")
}
func TestSharedQuotaSurvivesConcurrentConnections(t *testing.T) {
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Write(bytes.Repeat([]byte("z"),1024))}));defer server.Close()
 b:=newBudget(8192);c:=clientWithQuota(server.URL,b)
 var wg sync.WaitGroup
 for i:=0;i<32;i++ {wg.Add(1);go func(){defer wg.Done();resp,err:=c.Get(server.URL);if err==nil {io.Copy(io.Discard,resp.Body);resp.Body.Close()}}()}
 wg.Wait()
 if b.consumed>8192||b.remaining<0||b.consumed+b.remaining!=8192 {t.Fatalf("shared budget race: used=%d remaining=%d",b.consumed,b.remaining)}
 t.Logf("FCDE_CONCURRENT_SOCKET_READ_CEILING_PASS attempts=32 budget=8192 read=%d",b.consumed)
}
