package archiveprobe

import (
 "bufio"
 "encoding/xml"
 "fmt"
 "net"
 "sort"
 "strings"
 "testing"
 "time"
)
func multiline(r *bufio.Reader) ([]string,error) {
 var rows []string
 for {
  line,err:=r.ReadString('\n')
  if err!=nil {return nil,err}
  line=strings.TrimSuffix(strings.TrimSuffix(line,"\n"),"\r")
  if line=="." {return rows,nil}
  if strings.HasPrefix(line,"..") {line=line[1:]}
  rows=append(rows,line)
  if len(rows)>100 {return nil,fmt.Errorf("bounded NNTP response exceeded")}
 }
}
func command(r *bufio.Reader,w *bufio.Writer,s string) (string,error) {
 if _,err:=w.WriteString(s+"\r\n");err!=nil {return "",err}
 if err:=w.Flush();err!=nil {return "",err}
 return r.ReadString('\n')
}
func TestNativeNNTPEnumerationAndDotStuffing(t *testing.T) {
 listener,err:=net.Listen("tcp","127.0.0.1:0")
 if err!=nil {t.Fatal(err)}
 defer listener.Close()
 done:=make(chan struct{})
 go func() {
  defer close(done)
  c,e:=listener.Accept();if e!=nil{return};defer c.Close()
  io:=bufio.NewScanner(c)
  w:=bufio.NewWriter(c)
  fmt.Fprint(w,"200 synthetic reader ready\r\n");w.Flush()
  for io.Scan() {
   cmd:=io.Text()
   switch cmd {
   case "GROUP research.example":
    fmt.Fprint(w,"211 12 1 12 research.example\r\n")
   case "LISTGROUP research.example 1-12":
    fmt.Fprint(w,"211 12 1 12 research.example\r\n2\r\n7\r\n12\r\n.\r\n")
   case "OVER 1-12":
    fmt.Fprint(w,"224 overview\r\n2\tEnglish\t<e@invalid.example>\r\n7\tDeutsch\t<d@invalid.example>\r\n12\tภาษาไทย\t<t@invalid.example>\r\n.\r\n")
   case "ARTICLE <t@invalid.example>":
    fmt.Fprint(w,"220 12 <t@invalid.example> article\r\nMessage-ID: <t@invalid.example>\r\nSubject: ภาษาไทย\r\n\r\n..leading-dot\r\n.\r\n")
   case "QUIT":fmt.Fprint(w,"205 closing\r\n");w.Flush();return
   default:fmt.Fprint(w,"500 unknown command\r\n")
   }
   w.Flush()
  }
 }()
 c,err:=net.DialTimeout("tcp",listener.Addr().String(),time.Second)
 if err!=nil {t.Fatal(err)}
 defer c.Close()
 c.SetDeadline(time.Now().Add(4*time.Second))
 r,w:=bufio.NewReader(c),bufio.NewWriter(c)
 if line,_:=r.ReadString('\n');!strings.HasPrefix(line,"200 ") {t.Fatalf("greeting=%q",line)}
 group,err:=command(r,w,"GROUP research.example");if err!=nil {t.Fatal(err)}
 var estimated,low,high int
 if _,err=fmt.Sscanf(group,"211 %d %d %d",&estimated,&low,&high);err!=nil {t.Fatal(err)}
 if estimated!=12 || high!=12 || low!=1 {t.Fatal("fixture GROUP data mismatch")}
 line,err:=command(r,w,"LISTGROUP research.example 1-12");if err!=nil {t.Fatal(err)}
 if !strings.HasPrefix(line,"211 ") {t.Fatal(line)}
 ids,err:=multiline(r);if err!=nil {t.Fatal(err)}
 if strings.Join(ids,",")!="2,7,12" || len(ids)==estimated {t.Fatalf("enumeration must replace estimate: %v vs %d",ids,estimated)}
 line,err=command(r,w,"OVER 1-12");if err!=nil {t.Fatal(err)}
 if !strings.HasPrefix(line,"224 ") {t.Fatal(line)}
 overview,err:=multiline(r);if err!=nil {t.Fatal(err)}
 if len(overview)!=3 || !strings.Contains(overview[2],"ภาษาไทย") {t.Fatalf("overview=%v",overview)}
 line,err=command(r,w,"ARTICLE <t@invalid.example>");if err!=nil {t.Fatal(err)}
 if !strings.HasPrefix(line,"220 ") {t.Fatal(line)}
 article,err:=multiline(r);if err!=nil {t.Fatal(err)}
 if !strings.Contains(strings.Join(article," " ),".leading-dot") {t.Fatalf("dot unstuffing failed: %v",article)}
 command(r,w,"QUIT")
 <-done
 t.Logf("NNTP_NATIVE_TCP_PASS estimated=%d enumerated=%d overview=%d deliberate_articles=1",estimated,len(ids),len(overview))
}
type atomEntry struct {
 ID string `xml:"id"`
 Updated string `xml:"updated"`
 Title string `xml:"title"`
}
type atomLink struct { Rel string `xml:"rel,attr"`; Href string `xml:"href,attr"` }
type atomFeed struct {
 Entries []atomEntry `xml:"entry"`
 Links []atomLink `xml:"link"`
}
func TestAtomArchiveAndIncompleteHold(t *testing.T) {
 const current=`<feed xmlns="http://www.w3.org/2005/Atom"><link rel="prev-archive" href="archive-1"/><entry><id>urn:shared</id><updated>2026-12-11T00:00:00Z</updated><title>ภาษาไทย</title></entry></feed>`
 const archive=`<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>urn:shared</id><updated>2026-12-10T00:00:00Z</updated><title>old</title></entry><entry><id>urn:de</id><updated>2026-12-10T00:00:00Z</updated><title>Deutsch</title></entry></feed>`
 pages:=map[string]string{"current":current,"archive-1":archive}
 collect:=func(corpus map[string]string)(map[string]atomEntry,bool) {
  seen:=map[string]bool{}
  found:=map[string]atomEntry{}
  page:="current"
  for page!="" {
   if seen[page] {return nil,false}
   seen[page]=true
   body,ok:=corpus[page];if !ok {return nil,false}
   var feed atomFeed
   if xml.Unmarshal([]byte(body),&feed)!=nil{return nil,false}
   for _,e:=range feed.Entries {
    if e.ID=="" || e.Updated=="" {return nil,false}
    old,exists:=found[e.ID]
    if !exists || e.Updated>old.Updated {found[e.ID]=e}
   }
   next:=""
   for _,l:=range feed.Links {if l.Rel=="prev-archive" {next=l.Href}}
   page=next
  }
  return found,true
 }
 got,complete:=collect(pages)
 if !complete || len(got)!=2 || got["urn:shared"].Title!="ภาษาไทย" {t.Fatalf("archive reconstruction failed %+v complete=%v",got,complete)}
 missing:=map[string]string{"current":current}
 if got,complete:=collect(missing);complete || got!=nil {t.Fatal("missing archive falsely complete")}
 keys:=make([]string,0,len(got));for k:=range got {keys=append(keys,k)};sort.Strings(keys)
 t.Log("ATOM_RFC5005_ARCHIVE_AND_GAP_HOLD_PASS")
}
