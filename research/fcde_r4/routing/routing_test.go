package routingprobe

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "mime"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
)

const syntheticCID = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"

type provider struct {
 Schema string `json:"Schema"`
 ID string `json:"ID"`
 Addrs []string `json:"Addrs"`
 Protocols []string `json:"Protocols"`
 Other map[string]json.RawMessage `json:"-"`
}
type lookupReceipt struct {
 Outcome string
 HTTPStatus int
 Providers []provider
 RepeatedID []string
}
func lookup(ctx context.Context, client *http.Client, endpoint, cid string) (lookupReceipt,error) {
 // Source-safe reference only: a full adapter must validate CID/multiaddr, authorization,
 // consent, transport admission, source trust and cache freshness before any live request.
 if !strings.HasPrefix(cid,"baf") || len(cid)>120 {return lookupReceipt{},errors.New("invalid synthetic cid shape")}
 req,err:=http.NewRequestWithContext(ctx,"GET",strings.TrimSuffix(endpoint,"/")+"/routing/v1/providers/"+cid,nil)
 if err!=nil {return lookupReceipt{},err}
 req.Header.Set("Accept","application/json")
 resp,err:=client.Do(req)
 if err!=nil {return lookupReceipt{},err}
 defer resp.Body.Close()
 receipt:=lookupReceipt{HTTPStatus:resp.StatusCode}
 switch resp.StatusCode {
 case http.StatusNotFound:
  // Delegated Routing V1 provider lookup: 404 treated as 200 with zero records.
  receipt.Outcome="no_provider_records"
  return receipt,nil
 case http.StatusOK:
 case http.StatusUnprocessableEntity:return receipt,errors.New("invalid query: 422")
 default:return receipt,fmt.Errorf("upstream incomplete HTTP %d",resp.StatusCode)
 }
 mediaType,_,err:=mime.ParseMediaType(resp.Header.Get("Content-Type"))
 if err!=nil || mediaType!="application/json" {return receipt,errors.New("wrong or missing routing content-type")}
 data,err:=io.ReadAll(io.LimitReader(resp.Body,65537))
 if err!=nil || len(data)>65536 {return receipt,errors.New("routing body exceeds 64KiB")}
 var outer map[string]json.RawMessage
 if err=json.Unmarshal(data,&outer);err!=nil {return receipt,errors.New("invalid provider JSON")}
 raw,ok:=outer["Providers"]
 if !ok || string(raw)=="null" {return receipt,errors.New("missing Providers field")}
 var entries []map[string]json.RawMessage
 if err=json.Unmarshal(raw,&entries);err!=nil || len(entries)>100 {return receipt,errors.New("invalid or oversized provider array")}
 counts:=map[string]int{}
 for _,entry:=range entries {
  var p provider
  p.Other=map[string]json.RawMessage{}
  if err=json.Unmarshal(entry["ID"],&p.ID);err!=nil || p.ID=="" {return receipt,errors.New("missing provider id")}
  if err=json.Unmarshal(entry["Schema"],&p.Schema);err!=nil || p.Schema=="" {return receipt,errors.New("missing provider schema")}
  if v,ok:=entry["Addrs"];ok {if err=json.Unmarshal(v,&p.Addrs);err!=nil {return receipt,errors.New("malformed addresses")}}
  if v,ok:=entry["Protocols"];ok {if err=json.Unmarshal(v,&p.Protocols);err!=nil {return receipt,errors.New("malformed protocols")}}
  for k,v:=range entry {
   switch k {case "ID","Schema","Addrs","Protocols":default:p.Other[k]=v}
  }
  counts[p.ID]++
  receipt.Providers=append(receipt.Providers,p)
 }
 for _,p:=range receipt.Providers {if counts[p.ID]>1 {
  seen:=false
  for _,id:=range receipt.RepeatedID {if id==p.ID {seen=true;break}}
  if !seen {receipt.RepeatedID=append(receipt.RepeatedID,p.ID)}
 }}
 if len(receipt.Providers)==0 {receipt.Outcome="no_provider_records"} else {receipt.Outcome="provider_candidates"}
 return receipt,nil
}
func TestDelegatedRoutingObservedProvidersNotContent(t *testing.T) {
 hits:=0
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
  hits++
  if r.Method!="GET" || r.URL.Path!="/routing/v1/providers/"+syntheticCID || r.Header.Get("Accept")!="application/json" {http.Error(w,"bad shape",422);return}
  w.Header().Set("Content-Type","application/json")
  fmt.Fprint(w,`{"Providers":[{"Schema":"peer","ID":"bafzfixturepeer","Addrs":["/ip4/127.0.0.1/tcp/4999"],"Protocols":["transport-bitswap"],"Unknown": {"keep":true}},{"Schema":"peer","ID":"bafzfixturepeer","Addrs":["/ip4/127.0.0.1/tcp/5000"],"Protocols":["transport-bitswap"]}]}`)
 }))
 defer server.Close()
 got,err:=lookup(context.Background(),server.Client(),server.URL,syntheticCID)
 if err!=nil {t.Fatal(err)}
 if got.Outcome!="provider_candidates" || len(got.Providers)!=2 || len(got.RepeatedID)!=1 || got.RepeatedID[0]!="bafzfixturepeer" || hits!=1 {t.Fatalf("bad routing candidate %+v hits=%d",got,hits)}
 if string(got.Providers[0].Other["Unknown"])!=`{"keep":true}` {t.Fatal("unknown schema field dropped")}
 t.Log("DELEGATED_ROUTING_PROVIDER_RECORD_PASS provider-candidates=2 independent-count=unknown duplicate-ID=1 content-presence=unasserted")
}
func TestDelegatedRouting404AndEmptyAreNotContentAbsence(t *testing.T) {
 for _,status:=range []int{200,404} {
  server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   if status==200 {w.Header().Set("Content-Type","application/json");fmt.Fprint(w,`{"Providers":[]}`)}else {http.NotFound(w,r)}
  }))
  got,err:=lookup(context.Background(),server.Client(),server.URL,syntheticCID)
  server.Close()
  if err!=nil || got.Outcome!="no_provider_records" || got.HTTPStatus!=status {t.Fatalf("status %d got %+v err=%v",status,got,err)}
 }
 t.Log("DELEGATED_ROUTING_NO_PROVIDER_NOT_NO_CONTENT_PASS")
}
func TestDelegatedRoutingFailuresAreIncomplete(t *testing.T) {
 cases:=[]struct{name string;status int;contentType,body string}{
  {"unavailable",503,"application/json",`{}`},
  {"invalid-query",422,"application/json",`{}`},
  {"missing-body",200,"application/json",`{}`},
  {"malformed",200,"application/json",`{"Providers":[}`},
  {"wrong-content-type",200,"text/html",`{"Providers":[]}`},
  {"null-collection",200,"application/json",`{"Providers":null}`},
 }
 for _,tc:=range cases {
  t.Run(tc.name,func(t *testing.T){
   server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
    w.Header().Set("Content-Type",tc.contentType);w.WriteHeader(tc.status);fmt.Fprint(w,tc.body)
   }))
   got,err:=lookup(context.Background(),server.Client(),server.URL,syntheticCID)
   server.Close()
   if err==nil || got.Outcome=="no_provider_records" || got.Outcome=="provider_candidates" {t.Fatalf("incomplete was promoted %+v err=%v",got,err)}
  })
 }
 t.Log("DELEGATED_ROUTING_FAIL_CLOSED_PASS failures=6")
}
