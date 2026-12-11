package adcprobe

import (
 "errors"
 "fmt"
 "strings"
 "testing"
 "unicode/utf8"
)

// ADC 1.0.4 line/escape and selected state preflight only. Not a complete ADC client,
// session negotiator, authenticated identity check, NFC normalizer or wire implemention.
type frame struct {
 Type byte
 Action string
 Params []string
}
func decodeAtom(raw string) (string,error) {
 var b strings.Builder
 for i:=0;i<len(raw);i++ {
  if raw[i]!='\\' {b.WriteByte(raw[i]);continue}
  i++
  if i>=len(raw) {return "",errors.New("trailing ADC escape")}
  switch raw[i] {
  case 's':b.WriteByte(' ')
  case 'n':b.WriteByte('\n')
  case '\\':b.WriteByte('\\')
  default:return "",errors.New("reserved ADC escape")
  }
 }
 v:=b.String()
 if !utf8.ValidString(v) {return "",errors.New("invalid UTF-8")}
 return v,nil
}
func parse(line string) (frame,error) {
 if len(line)>4096 || len(line)<5 || line[len(line)-1]!='\n' {return frame{},errors.New("invalid ADC frame boundary")}
 body:=strings.TrimSuffix(line,"\n")
 if strings.ContainsAny(body,"\x00\r\n") || !utf8.ValidString(body) {return frame{},errors.New("invalid ADC wire characters")}
 tokens:=strings.Split(body," ")
 if len(tokens)==0 || len(tokens[0])!=4 {return frame{},errors.New("ADC command must be FOURCC")}
 cmd:=tokens[0]
 if !strings.ContainsRune("BCDEFHIU",rune(cmd[0])) {return frame{},errors.New("invalid ADC transport context")}
 for i:=1;i<4;i++ {if cmd[i]<'A' || cmd[i]>'Z' {return frame{},errors.New("invalid ADC operation")}
 }
 parsed:=frame{Type:cmd[0],Action:cmd[1:]}
 for _,token:=range tokens[1:] {
  if token=="" {return frame{},errors.New("unescaped parameter separator")}
  decoded,err:=decodeAtom(token)
  if err!=nil {return frame{},err}
  parsed.Params=append(parsed.Params,decoded)
 }
 return parsed,nil
}
func nextState(state string, f frame) (string,error) {
 switch state {
 case "PROTOCOL":
  if f.Action!="SUP" {return state,fmt.Errorf("command %s is illegal before feature agreement",f.Action)}
  return "IDENTIFY",nil
 case "IDENTIFY":
  if f.Action!="INF" {return state,errors.New("identity incomplete")}
  return "NORMAL",nil
 case "NORMAL":
  switch f.Action {
  case "SCH","RES","INF","MSG","GET","GFI","STA","SUP","QUI":return state,nil
  case "SND":return "DATA",nil
  }
  return state,errors.New("operation not implemented in narrow reference")
 case "DATA":
  return state,errors.New("data transfer state requires exact binary-byte counter, not line parser")
 }
 return state,errors.New("unknown session state")
}
func safeSharePath(name string) bool {
 if name=="" || strings.ContainsAny(name,"\x00\r\n") {return false}
 for _,part:=range strings.Split(name,"/") {if part=="." || part==".." {return false}}
 return true
}
func TestADCUnicodeAndEscapeRules(t *testing.T) {
 f,err:=parse("CINF NIภาษาไทย\\smetadata DEfirst\\nsecond PWback\\\\slash\n")
 if err!=nil {t.Fatal(err)}
 if f.Type!='C' || f.Action!="INF" || len(f.Params)!=3 ||
  f.Params[0]!="NIภาษาไทย metadata" ||
  f.Params[1]!="DEfirst\nsecond" ||
  f.Params[2]!="PWback\\slash" {t.Fatalf("ADC escaped decode wrong %+v",f)}
 t.Log("ADC10_UTF8_AND_ESCAPES_PASS")
}
func TestADCUnknownEscapeAndBadWireRefused(t *testing.T) {
 cases:=[]string{
  "CINF NIbad\\q\n",
  "CINF NIdangling\\\n",
  "CINF NIraw space\n", // valid literal separator; not a legal single-value NI field, tested below separately
  "QINF NIbad\n",
  "CInF NIbad\n",
  "CINF NIbad\r\n",
  "CINF NIbad",
  "CINF NI\xff\n",
 }
 for i,c:=range cases {
  if i==2 {
   // A parser cannot decide whether two raw fields were intended as one escaped parameter.
   f,e:=parse(c)
   if e!=nil || len(f.Params)!=2 {t.Fatalf("raw separator semantics wrong: %+v %v",f,e)}
   continue
  }
  if f,e:=parse(c);e==nil {t.Fatalf("accepted malformed frame %d: %+v",i,f)}
 }
 t.Log("ADC10_RESERVED_ESCAPE_INVALID_UTF8_BOUNDARY_REFUSAL_PASS")
}
func TestADCHandshakeAndShareTraversalHolds(t *testing.T) {
 state:="PROTOCOL"
 search,err:=parse("CSCH ANfixture\n")
 if err!=nil {t.Fatal(err)}
 if _,err=nextState(state,search);err==nil {t.Fatal("search admitted before handshake")}
 for _,msg:=range []string{"CSUP ADBASE\n","CINF NIfixture\n","CSCH ANfixture\n"} {
  f,e:=parse(msg);if e!=nil {t.Fatal(e)}
  state,e=nextState(state,f);if e!=nil {t.Fatalf("state=%s cmd=%s err=%v",state,msg,e)}
 }
 if state!="NORMAL" {t.Fatal("failed to progress to normal")}
 for _,bad:=range []string{"/dir/../protected.txt","/dir/./same.txt","../outside"} {
  if safeSharePath(bad) {t.Fatalf("accepted traversal path %q",bad)}
 }
 if !safeSharePath("/dir/ไทย.txt") {t.Fatal("safe UTF-8 path rejected")}
 t.Log("ADC10_STATE_AND_SHARE_PATH_HOLDS_PASS NFC/auth/VERIFY/DATA not implemented")
}
