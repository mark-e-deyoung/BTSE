package syncprobe

import (
 "context"
 "encoding/xml"
 "fmt"
 "io"
 "net/http"
 "net/http/httptest"
 "net/url"
 "strings"
 "testing"
 "time"
)
type errorNode struct {Code string `xml:"code,attr"`;Value string `xml:",chardata"`}
type tokenNode struct {Expiration string `xml:"expirationDate,attr"`;Cursor string `xml:"cursor,attr"`;ApproxSize string `xml:"completeListSize,attr"`;Value string `xml:",chardata"`}
type recordNode struct {Header struct{ID string `xml:"identifier"`;Date string `xml:"datestamp"`;Status string `xml:"status,attr"`} `xml:"header"`}
type response struct {
 XMLName xml.Name `xml:"OAI-PMH"`
 Records []recordNode `xml:"ListRecords>record"`
 Token tokenNode `xml:"ListRecords>resumptionToken"`
 Error errorNode `xml:"error"`
}
type result struct {IDs []string;Deleted []string;Status string}
// A generated-only OAI envelope preflight. It is not a production OAI adapter.
func harvest(ctx context.Context,client *http.Client,base string,now time.Time,limit int) (result,error) {
 out:=result{Status:"incomplete"}; seen:=map[string]bool{}
 var token string
 for n:=0;n<limit;n++ {
  q:=url.Values{"verb":{"ListRecords"}}
  if token=="" {q.Set("metadataPrefix","oai_dc")} else {q.Set("resumptionToken",token)}
  req,err:=http.NewRequestWithContext(ctx,"GET",base+"?"+q.Encode(),nil);if err!=nil{return result{},err}
  r,err:=client.Do(req);if err!=nil{return result{},err}
  if r.StatusCode!=200 {r.Body.Close();return result{},fmt.Errorf("HTTP%d: not no-result",r.StatusCode)}
  var frame response
  err=xml.NewDecoder(io.LimitReader(r.Body,1<<20)).Decode(&frame);r.Body.Close()
  if err!=nil||frame.XMLName.Local!="OAI-PMH" {return result{},fmt.Errorf("invalid XML %v",err)}
  if frame.Error.Code!="" {
   if frame.Error.Code=="noRecordsMatch"&&n==0 {return result{Status:"native-no-records-match"},nil}
   return result{},fmt.Errorf("provider error %s",frame.Error.Code)
  }
  for _,v:=range frame.Records {
   if v.Header.ID==""||v.Header.Date=="" {return result{},fmt.Errorf("malformed record")}
   if v.Header.Status=="deleted" {out.Deleted=append(out.Deleted,v.Header.ID)} else {out.IDs=append(out.IDs,v.Header.ID)}
  }
  next:=strings.TrimSpace(frame.Token.Value)
  if next=="" {out.Status="complete";return out,nil}
  if seen[next] {return result{},fmt.Errorf("reused continuation token")}
  seen[next]=true
  if frame.Token.Expiration!="" {
   deadline,err:=time.Parse(time.RFC3339,frame.Token.Expiration)
   if err!=nil||!now.Before(deadline) {return result{},fmt.Errorf("expired/invalid token")}
  }
  token=next
 }
 return result{},fmt.Errorf("page ceiling exhausted")
}
func TestOAITokenExpiryWithoutFollowOnRequest(t *testing.T) {
 count:=0
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  count++
  if count!=1 {t.Errorf("unexpected request after expired token")}
  fmt.Fprint(w,`<OAI-PMH><ListRecords><record><header><identifier>urn:a</identifier><datestamp>2026-12-10</datestamp></header></record><resumptionToken expirationDate="2026-12-10T23:59:59Z">old</resumptionToken></ListRecords></OAI-PMH>`)
 }));defer server.Close()
 got,err:=harvest(context.Background(),server.Client(),server.URL,time.Date(2026,12,11,0,0,0,0,time.UTC),3)
 if err==nil||got.Status!=""||count!=1 {t.Fatalf("token expiry bypass %+v %v %d",got,err,count)}
 t.Log("FCDE_TOKEN_EXPIRY_FAIL_CLOSED_PASS")
}
func TestOAIBadResumptionNotEmptyResult(t *testing.T) {
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.Query().Get("resumptionToken")=="" {
   fmt.Fprint(w,`<OAI-PMH><ListRecords><record><header><identifier>urn:a</identifier><datestamp>2026-12-10</datestamp></header></record><resumptionToken>next</resumptionToken></ListRecords></OAI-PMH>`)
  }else {fmt.Fprint(w,`<OAI-PMH><error code="badResumptionToken">expired</error></OAI-PMH>`)}
 }));defer server.Close()
 got,err:=harvest(context.Background(),server.Client(),server.URL,time.Date(2026,12,11,0,0,0,0,time.UTC),3)
 if err==nil||got.Status!="" {t.Fatalf("bad continuation promoted: %+v %v",got,err)}
 t.Log("FCDE_OAI_BAD_TOKEN_UNKNOWN_PASS")
}
func TestOAIProviderNoRecordsMatchDistinctFromHTTP503(t *testing.T) {
 for _,tc:=range []struct{name string;status int;body string;expected string}{
  {"native_empty",200,`<OAI-PMH><error code="noRecordsMatch">none</error></OAI-PMH>`,"native-no-records-match"},
  {"transport_failure",503,"unavailable",""},
 } {
  t.Run(tc.name,func(t *testing.T){
   server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(tc.status);fmt.Fprint(w,tc.body)}));defer server.Close()
   got,err:=harvest(context.Background(),server.Client(),server.URL,time.Now(),2)
   if got.Status!=tc.expected||(tc.status!=200&&err==nil)||(tc.status==200&&err!=nil) {t.Fatalf("%+v %v",got,err)}
  })
 }
 t.Log("FCDE_NO_RECORDS_VS_PROVIDER_FAILURE_PASS")
}
func TestOAISizeEstimateDoesNotProveCoverage(t *testing.T) {
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  fmt.Fprint(w,`<OAI-PMH><ListRecords><record><header><identifier>urn:a</identifier><datestamp>2026-12-11</datestamp></header></record><resumptionToken cursor="0" completeListSize="1">again</resumptionToken></ListRecords></OAI-PMH>`)
 }));defer server.Close()
 got,err:=harvest(context.Background(),server.Client(),server.URL,time.Date(2026,12,11,0,0,0,0,time.UTC),2)
 if err==nil||got.Status!="" {t.Fatalf("provider estimate used as complete: %+v %v",got,err)}
 t.Log("FCDE_ESTIMATE_NOT_COMPLETENESS_PASS")
}
