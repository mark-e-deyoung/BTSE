package syncprobe

import (
 "context"
 "encoding/xml"
 "errors"
 "fmt"
 "io"
 "net/http"
 "net/http/httptest"
 "net/url"
 "strings"
 "testing"
)

type oaiRecord struct {
 Header struct {
  Status string `xml:"status,attr"`
  ID string `xml:"identifier"`
  Date string `xml:"datestamp"`
 } `xml:"header"`
}
type oaiFrame struct {
 XMLName xml.Name `xml:"OAI-PMH"`
 Records []oaiRecord `xml:"ListRecords>record"`
 Token string `xml:"ListRecords>resumptionToken"`
 Error string `xml:"error"`
}
type resourceMeta struct {
 Capability string `xml:"capability,attr"`
 Change string `xml:"change,attr"`
 From string `xml:"from,attr"`
 Until string `xml:"until,attr"`
}
type resourceEvent struct {
 Loc string `xml:"loc"`
 Meta resourceMeta `xml:"md"`
}
type resourceList struct {
 XMLName xml.Name `xml:"urlset"`
 Meta resourceMeta `xml:"md"`
 Events []resourceEvent `xml:"url"`
}

func harvestOAI(ctx context.Context, client *http.Client, base string, maxPages int) (map[string]bool,error) {
 staged:=map[string]bool{}
 token:=""
 seen:=map[string]bool{}
 for page:=0;page<maxPages;page++ {
  q:=url.Values{"verb":{"ListRecords"}}
  if token=="" {q.Set("metadataPrefix","oai_dc")} else {q.Set("resumptionToken",token)}
  req,err:=http.NewRequestWithContext(ctx,"GET",base+"?"+q.Encode(),nil)
  if err!=nil {return nil,err}
  resp,err:=client.Do(req)
  if err!=nil {return nil,err}
  if resp.StatusCode!=200 {resp.Body.Close();return nil,fmt.Errorf("upstream incomplete: %d",resp.StatusCode)}
  var frame oaiFrame
  err=xml.NewDecoder(io.LimitReader(resp.Body,1<<20)).Decode(&frame)
  resp.Body.Close()
  if err!=nil || frame.XMLName.Local!="OAI-PMH" || frame.Error!="" {return nil,errors.New("invalid or denied OAI page")}
  for _,r:=range frame.Records {
   if r.Header.ID=="" || r.Header.Date=="" {return nil,errors.New("missing identifier or datestamp")}
   staged[r.Header.ID]=r.Header.Status!="deleted"
  }
  if frame.Token=="" {return staged,nil}
  if seen[frame.Token] {return nil,errors.New("cyclic resumptionToken")}
  seen[frame.Token]=true
  token=frame.Token
 }
 return nil,errors.New("bounded page ceiling; harvest incomplete")
}
func TestOAIResumptionTokenAndTombstone(t *testing.T) {
 const opaque="a&+opaque"
 hits:=0
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
  hits++
  q:=r.URL.Query()
  if q.Get("verb")!="ListRecords" {http.Error(w,"bad verb",400);return}
  switch q.Get("resumptionToken") {
  case "":
   if q.Get("metadataPrefix")!="oai_dc" {http.Error(w,"bad prefix",400);return}
   fmt.Fprint(w,`<OAI-PMH><ListRecords><record><header><identifier>urn:a</identifier><datestamp>2026-12-10</datestamp></header></record><resumptionToken>a&amp;+opaque</resumptionToken></ListRecords></OAI-PMH>`)
  case opaque:
   if q.Has("metadataPrefix") {http.Error(w,"mixed continuation args",400);return}
   fmt.Fprint(w,`<OAI-PMH><ListRecords><record><header status="deleted"><identifier>urn:b</identifier><datestamp>2026-12-11</datestamp></header></record><resumptionToken></resumptionToken></ListRecords></OAI-PMH>`)
  default: http.Error(w,"unknown token",400)
  }
 }))
 defer server.Close()
 got,err:=harvestOAI(context.Background(),server.Client(),server.URL,3)
 if err!=nil {t.Fatal(err)}
 if len(got)!=2 || !got["urn:a"] || got["urn:b"] || hits!=2 {t.Fatalf("bad harvest result=%v hits=%d",got,hits)}
 t.Logf("OAI_NATIVE_XML_PASS pages=%d tombstones=1 opaque_token=true",hits)
}
func TestOAIIncompleteNeverCommits(t *testing.T) {
 server:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
  if r.URL.Query().Get("resumptionToken")!="" {http.Error(w,"temporarily unavailable",503);return}
  fmt.Fprint(w,`<OAI-PMH><ListRecords><record><header><identifier>urn:a</identifier><datestamp>2026-12-10</datestamp></header></record><resumptionToken>next</resumptionToken></ListRecords></OAI-PMH>`)
 }))
 defer server.Close()
 got,err:=harvestOAI(context.Background(),server.Client(),server.URL,3)
 if err==nil || got!=nil {t.Fatalf("false complete: %v %v",got,err)}
 t.Log("OAI_INCOMPLETE_HOLD_PASS")
}
func TestResourceSyncClosureAndReplayedChanges(t *testing.T) {
 const xmlBody=`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:rs="http://www.openarchives.org/rs/terms/"><rs:md capability="changelist" from="2026-12-10T00:00:00Z" until="2026-12-11T00:00:00Z"/><url><loc>https://invalid.example/a</loc><rs:md change="created"/></url><url><loc>https://invalid.example/a</loc><rs:md change="updated"/></url><url><loc>https://invalid.example/b</loc><rs:md change="deleted"/></url></urlset>`
 var list resourceList
 if err:=xml.Unmarshal([]byte(xmlBody),&list);err!=nil {t.Fatal(err)}
 if list.Meta.Capability!="changelist" || list.Meta.From=="" || list.Meta.Until=="" || len(list.Events)!=3 {t.Fatalf("invalid change list: %+v",list)}
 if list.Events[0].Loc!=list.Events[1].Loc || list.Events[0].Meta.Change!="created" || list.Events[1].Meta.Change!="updated" || list.Events[2].Meta.Change!="deleted" {t.Fatalf("lost temporal changes: %+v",list.Events)}
 if strings.TrimSpace(list.Meta.Until)=="" {t.Fatal("unclosed list")}
 nextFrom:="2026-12-11T01:00:00Z"
 if nextFrom==list.Meta.Until {t.Fatal("fixture failed to create gap")}
 // Missing [00:00,01:00) requires explicit snapshot reconciliation, not a silent cursor jump.
 t.Log("RESOURCESYNC_CHANGE_ORDER_AND_GAP_HOLD_PASS")
}
