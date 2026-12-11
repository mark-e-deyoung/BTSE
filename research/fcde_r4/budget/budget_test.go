package budgetprobe

import (
 "bytes"
 "context"
 "crypto/sha256"
 "errors"
 "fmt"
 "io"
 "net/http"
 "net/http/httptest"
 "strings"
 "sync/atomic"
 "testing"
)
type node struct {
 Data []byte
 Children []string
}
type receipt struct {
 ID string
 Bytes int
 Digest string
}
func fetchPlan(ctx context.Context, client *http.Client, base string, graph map[string]node, plan []string, bodyBudget int64) ([]receipt,error) {
 if len(plan)==0 || plan[0]!="root" || bodyBudget<=0 {return nil,errors.New("invalid plan or budget")}
 staged:=[]receipt{}
 visited:=map[string]bool{}
 available:=map[string]bool{"root":true}
 var used int64
 for _,id:=range plan {
  if visited[id] || !available[id] {return nil,fmt.Errorf("nonclosure or duplicate node %q",id)}
  meta,ok:=graph[id]
  if !ok {return nil,fmt.Errorf("unknown manifest node %q",id)}
  remaining:=bodyBudget-used
  if remaining<=0 {return nil,errors.New("body ceiling exhausted")}
  req,err:=http.NewRequestWithContext(ctx,"GET",base+"/"+id,nil)
  if err!=nil {return nil,err}
  resp,err:=client.Do(req)
  if err!=nil {return nil,err}
  if resp.StatusCode!=200 {resp.Body.Close();return nil,fmt.Errorf("missing block HTTP%d",resp.StatusCode)}
  blob,err:=io.ReadAll(io.LimitReader(resp.Body,remaining+1))
  resp.Body.Close()
  if err!=nil {return nil,err}
  if int64(len(blob))>remaining {return nil,errors.New("body ceiling crossed: no commit")}
  if sha256.Sum256(blob)!=sha256.Sum256(meta.Data) {return nil,errors.New("block digest mismatch")}
  used+=int64(len(blob))
  staged=append(staged,receipt{ID:id,Bytes:len(blob),Digest:fmt.Sprintf("%x",sha256.Sum256(blob))})
  visited[id]=true
  for _,child:=range meta.Children {if child=="" {return nil,errors.New("empty DAG child")};available[child]=true}
 }
 return staged,nil
}
func TestDAGSelectiveClosureAndBodyCeiling(t *testing.T) {
 graph:=map[string]node{
  "root":{Data:[]byte("synthetic DAG manifest"),Children:[]string{"a","b"}},
  "a":{Data:bytes.Repeat([]byte{0xa1},1024)},
  "b":{Data:bytes.Repeat([]byte{0xb2},4096)},
 }
 var count atomic.Int32
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
  count.Add(1)
  id:=strings.TrimPrefix(r.URL.Path,"/")
  n,ok:=graph[id];if !ok {http.NotFound(w,r);return}
  w.Write(n.Data)
 }))
 defer server.Close()
 receipts,err:=fetchPlan(context.Background(),server.Client(),server.URL,graph,[]string{"root","a"},1200)
 if err!=nil {t.Fatal(err)}
 if len(receipts)!=2 || count.Load()!=2 || receipts[1].Bytes!=1024 {t.Fatalf("unnecessary sibling or wrong receipt %+v requests=%d",receipts,count.Load())}
 got,err:=fetchPlan(context.Background(),server.Client(),server.URL,graph,[]string{"root","a"},100)
 if err==nil || got!=nil {t.Fatalf("false complete despite bound: %+v %v",got,err)}
 got,err=fetchPlan(context.Background(),server.Client(),server.URL,graph,[]string{"root","missing"},1200)
 if err==nil || got!=nil {t.Fatalf("unknown link treated complete: %+v %v",got,err)}
 t.Logf("DAG_BODY_BUDGET_PASS verified_blocks=%d selected_payload=%d requests=%d; no IP-wire cap claimed",len(receipts),receipts[1].Bytes,count.Load())
}
func TestDAGCancellationNoReceipt(t *testing.T) {
 graph:=map[string]node{"root":{Data:[]byte("slow root")}}
 entered:=make(chan struct{})
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
  close(entered)
  <-r.Context().Done()
 }))
 defer server.Close()
 ctx,cancel:=context.WithCancel(context.Background())
 defer cancel()
 go func(){<-entered;cancel()}()
 got,err:=fetchPlan(ctx,server.Client(),server.URL,graph,[]string{"root"},100)
 if err==nil || got!=nil {t.Fatalf("cancel yielded committed evidence: %+v %v",got,err)}
 t.Log("DAG_CONTEXT_CANCEL_NO_COMMIT_PASS")
}
func TestDAGDigestTamperFailClosed(t *testing.T) {
 graph:=map[string]node{"root":{Data:[]byte("expected")}}
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {w.Write([]byte("tampered"))}))
 defer server.Close()
 got,err:=fetchPlan(context.Background(),server.Client(),server.URL,graph,[]string{"root"},100)
 if err==nil || got!=nil {t.Fatalf("tamper incorrectly admitted: %+v %v",got,err)}
 t.Log("DAG_HASH_MISMATCH_HOLD_PASS")
}
