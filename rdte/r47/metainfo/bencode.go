// Package metainfo independently interprets the raw BEP3 v1 info dictionary
// for the bounded BTSE advisory piece geometry. Go stdlib, zero external IO.
// A hash match alone DOES NOT establish HLIB source trust or native peer origin.
package metainfo

import (
 "bytes"
 "crypto/sha1"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "fmt"
 "strconv"
 "strings"
 "unicode/utf8"
 task "../../r26/task"
)
var ErrInvalid=errors.New("R47 invalid, unsupported or noncanonical v1 info")
const maxRaw=2<<20
type node struct{
 kind byte
 data []byte
 integer int64
 array []node
 dict map[string]node
}
type parser struct{b []byte;pos,visits int}
func(p *parser)parse(depth int)(node,error){
 if depth>16||p.visits>=16384||p.pos>=len(p.b){return node{},ErrInvalid}
 p.visits++
 b:=p.b[p.pos];p.pos++
 switch {
 case b=='i':
  start:=p.pos
  for p.pos<len(p.b)&&p.b[p.pos]!='e'{p.pos++}
  if p.pos>=len(p.b){return node{},ErrInvalid}
  digits:=string(p.b[start:p.pos]);p.pos++
  if digits==""||strings.HasPrefix(digits,"+")||strings.HasPrefix(digits,"-0")||
   (strings.HasPrefix(digits,"0")&&len(digits)>1){return node{},ErrInvalid}
  v,err:=strconv.ParseInt(digits,10,64)
  if err!=nil{return node{},ErrInvalid}
  return node{kind:'i',integer:v},nil
 case b=='l':
  items:=[]node{}
  for p.pos<len(p.b)&&p.b[p.pos]!='e'{
   if len(items)>=512{return node{},ErrInvalid}
   child,err:=p.parse(depth+1);if err!=nil{return node{},err}
   items=append(items,child)
  }
  if p.pos>=len(p.b){return node{},ErrInvalid}
  p.pos++;return node{kind:'l',array:items},nil
 case b=='d':
  m:=map[string]node{};previous:=""
  for p.pos<len(p.b)&&p.b[p.pos]!='e'{
   if len(m)>=512{return node{},ErrInvalid}
   key,err:=p.parse(depth+1)
   if err!=nil||key.kind!='s'||len(key.data)==0{return node{},ErrInvalid}
   k:=string(key.data)
   if len(m)>0&&k<=previous{return node{},ErrInvalid}
   previous=k
   child,err:=p.parse(depth+1);if err!=nil{return node{},err}
   m[k]=child
  }
  if p.pos>=len(p.b){return node{},ErrInvalid}
  p.pos++;return node{kind:'d',dict:m},nil
 case b>='0'&&b<='9':
  start:=p.pos-1
  for p.pos<len(p.b)&&p.b[p.pos]!=':'{
   if p.b[p.pos]<'0'||p.b[p.pos]>'9'{return node{},ErrInvalid}
   if p.pos-start>8{return node{},ErrInvalid}
   p.pos++
  }
  if p.pos>=len(p.b){return node{},ErrInvalid}
  digits:=string(p.b[start:p.pos]);p.pos++
  if len(digits)>1&&digits[0]=='0'{return node{},ErrInvalid}
  n,err:=strconv.Atoi(digits)
  if err!=nil||n<0||n>maxRaw||n>len(p.b)-p.pos{return node{},ErrInvalid}
  raw:=p.b[p.pos:p.pos+n];p.pos+=n
  return node{kind:'s',data:raw},nil
 default:return node{},ErrInvalid
 }
}
type Layout struct {
 FileSizes []int64
 PieceLength int64
 PieceSHA1 []string
 InfoSHA1 string
 ManifestSHA256 string
}
func stringField(n node)bool{return n.kind=='s'&&len(n.data)>0&&len(n.data)<=255&&utf8.Valid(n.data)}
func safePart(s []byte)bool{
 if len(s)==0||len(s)>255||!utf8.Valid(s){return false}
 value:=string(s)
 if value=="."||value==".."||strings.HasSuffix(value,".")||
  strings.HasSuffix(value," ")||strings.ContainsAny(value,"/\\:*?\"<>|"){return false}
 for _,r:=range value {if r<32||r==127{return false}}
 base:=strings.ToUpper(strings.Split(value,".")[0])
 switch base{
 case "CON","PRN","AUX","NUL","COM1","COM2","COM3","COM4","COM5","COM6","COM7","COM8","COM9",
 "LPT1","LPT2","LPT3","LPT4","LPT5","LPT6","LPT7","LPT8","LPT9":return false
 }
 return true
}
// DecodeInfo requires the EXACT canonical raw bencoded v1 "info" dictionary;
// not an enclosing torrent metadata envelope or a v2 hybrid dictionary.
// Conservative subset: safe UTF8 local filenames, no symlinks, no v2 fields.
// This parser is an independent structural oracle for the resolver PiecePlan.
func DecodeInfo(raw []byte)(Layout,error){
 if len(raw)<2||len(raw)>maxRaw{return Layout{},ErrInvalid}
 p:=parser{b:raw}
 root,err:=p.parse(0)
 if err!=nil||p.pos!=len(raw)||root.kind!='d'{return Layout{},ErrInvalid}
 m:=root.dict
 if _,ok:=m["meta version"];ok{return Layout{},ErrInvalid}
 if _,ok:=m["file tree"];ok{return Layout{},ErrInvalid}
 if _,ok:=m["root hash"];ok{return Layout{},ErrInvalid}
 if !stringField(m["name"])||!safePart(m["name"].data){return Layout{},ErrInvalid}
 pl,pieces:=m["piece length"],m["pieces"]
 if pl.kind!='i'||pl.integer<4096||pl.integer>1<<20||
  pieces.kind!='s'||len(pieces.data)==0||len(pieces.data)%20!=0{return Layout{},ErrInvalid}
 var sizes []int64
 files,hasFiles:=m["files"];single,hasSingle:=m["length"]
 if hasFiles==hasSingle{return Layout{},ErrInvalid}
 if hasFiles{
  if files.kind!='l'||len(files.array)==0||len(files.array)>128{return Layout{},ErrInvalid}
  for _,entry:=range files.array{
   if entry.kind!='d'{return Layout{},ErrInvalid}
   size,path:=entry.dict["length"],entry.dict["path"]
   if _,symlink:=entry.dict["attr"];symlink{return Layout{},ErrInvalid}
   if size.kind!='i'||size.integer<0||size.integer>64<<20||
    path.kind!='l'||len(path.array)==0||len(path.array)>16{return Layout{},ErrInvalid}
   for _,element:=range path.array {
    if element.kind!='s'||!safePart(element.data){return Layout{},ErrInvalid}
   }
   sizes=append(sizes,size.integer)
  }
 }else{
  if single.kind!='i'||single.integer<1||single.integer>64<<20{return Layout{},ErrInvalid}
  sizes=[]int64{single.integer}
 }
 var total int64
 for _,size:=range sizes{
  if size<0||total+size>128<<20{return Layout{},ErrInvalid}
  total+=size
 }
 if total==0||int64(len(pieces.data))/20!=(total+pl.integer-1)/pl.integer{return Layout{},ErrInvalid}
 out:=Layout{FileSizes:sizes,PieceLength:pl.integer,PieceSHA1:make([]string,0,len(pieces.data)/20)}
 for i:=0;i<len(pieces.data);i+=20{out.PieceSHA1=append(out.PieceSHA1,hex.EncodeToString(pieces.data[i:i+20]))}
 h:=sha1.Sum(raw);out.InfoSHA1=hex.EncodeToString(h[:])
 d:=sha256.Sum256(raw);out.ManifestSHA256="sha256:"+hex.EncodeToString(d[:])
 return out,nil
}
func VerifyPlan(raw []byte,plan task.PiecePlan)error{
 m,err:=DecodeInfo(raw);if err!=nil{return err}
 if plan.Scope.Target!=m.InfoSHA1||plan.Scope.Manifest!=m.ManifestSHA256||
  plan.PieceLength!=m.PieceLength||len(plan.FileSizes)!=len(m.FileSizes)||
  len(plan.PieceSHA1)!=len(m.PieceSHA1){return ErrInvalid}
 for i,n:=range m.FileSizes{if plan.FileSizes[i]!=n{return fmt.Errorf("%w: file sizes differ",ErrInvalid)}}
 for i,n:=range m.PieceSHA1{if !strings.EqualFold(plan.PieceSHA1[i],n){return ErrInvalid}}
 return nil
}
var _=bytes.Compare
