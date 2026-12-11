// Package client is an isolated generated-only BTSE task-control HTTP client.
// It creates no scheduler, token, acquisition endpoint or persistent credentials.
// For research it deliberately allows only numeric loopback URLs; native remote
// HLIB transport, TLS identity and credential delivery remain unqualified.
package client

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/url"
 "strings"
 "time"
)
const requestLimit=256*1024
var ErrRefused=errors.New("R38 task client request refused")
type Request struct {
 Operation string
 Token string
 Body json.RawMessage
}
var permittedFields=map[string]bool{
 "state":true,"attempt":true,"request_id":true,
 "acquired_bytes":true,"implicit_acquisition":true,
 "verified_piece_bytes":true,"range_digest":true,
 "authorization_scope":true,"error":true,"retry_automatically":true,
}
func ServerRoute(server string)(string,error){
 u,err:=url.Parse(server)
 if err!=nil||u==nil||u.Scheme!="http"||u.User!=nil||u.Path!=""||
  u.RawQuery!=""||u.Fragment!=""||u.Opaque!=""{return "",ErrRefused}
 ip:=net.ParseIP(u.Hostname())
 if ip==nil||!ip.IsLoopback()||u.Port()==""{return "",ErrRefused}
 return strings.TrimSuffix(u.String(),"/"),nil
}
func decode(input io.Reader)(Request,error){
 raw,err:=io.ReadAll(io.LimitReader(input,requestLimit+1))
 if err!=nil||len(raw)>requestLimit{return Request{},ErrRefused}
 var req Request
 d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
 if err=d.Decode(&req);err!=nil{return Request{},ErrRefused}
 var extra any
 if err=d.Decode(&extra);!errors.Is(err,io.EOF){return Request{},ErrRefused}
 if len(req.Token)<8||len(req.Token)>4096||strings.ContainsAny(req.Token,"\x00\r\n")||
  len(req.Body)==0||!json.Valid(req.Body){return Request{},ErrRefused}
 switch req.Operation {
 case "prepare","status","cancel":
 default:return Request{},ErrRefused
 }
 var object map[string]json.RawMessage
 if err=json.Unmarshal(req.Body,&object);err!=nil||len(object)==0{return Request{},ErrRefused}
 return req,nil
}
// Execute returns HTTP status and sanitizes every output field. A denied task
// is a valid transport exchange with a non-200 status, not an acquisition permit.
func Execute(ctx context.Context,server string,in io.Reader,out io.Writer)(int,error){
 base,err:=ServerRoute(server);if err!=nil{return 0,ErrRefused}
 httpClient:=http.Client{Timeout:4*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 return execute(ctx,base,httpClient,in,out)
}
// All supported local transports share the exact same request/response
// authorization, bounded decoding, redirect refusal and output redaction.
func execute(ctx context.Context,base string,httpClient http.Client,in io.Reader,out io.Writer)(int,error){
 req,err:=decode(in);if err!=nil{return 0,ErrRefused}
 route:=base+"/v1/tasks/"+req.Operation
 httpReq,err:=http.NewRequestWithContext(ctx,http.MethodPost,route,bytes.NewReader(req.Body))
 if err!=nil{return 0,ErrRefused}
 httpReq.Header.Set("Authorization","Bearer "+req.Token)
 httpReq.Header.Set("X-BTSE-Intent","task-v1")
 httpReq.Header.Set("Content-Type","application/json")
 httpReq.Header.Set("Accept","application/json")
 response,err:=httpClient.Do(httpReq)
 if err!=nil{return 0,ErrRefused}
 defer response.Body.Close()
 if response.StatusCode>=300&&response.StatusCode<400{return response.StatusCode,ErrRefused}
 if !strings.HasPrefix(response.Header.Get("Content-Type"),"application/json") {
  return response.StatusCode,ErrRefused
 }
 raw,err:=io.ReadAll(io.LimitReader(response.Body,requestLimit+1))
 if err!=nil||len(raw)>requestLimit{return response.StatusCode,ErrRefused}
 fields:=map[string]json.RawMessage{}
 if err=json.Unmarshal(raw,&fields);err!=nil||fields==nil{return response.StatusCode,ErrRefused}
 result:=map[string]json.RawMessage{}
 for k,v:=range fields{
  if !permittedFields[k]{return response.StatusCode,ErrRefused}
  result[k]=v
 }
 if response.StatusCode==http.StatusOK {
  if len(result["state"])==0 ||len(result["request_id"])==0{return response.StatusCode,ErrRefused}
 }else if len(result["error"])==0{
  return response.StatusCode,ErrRefused
 }
 result["http_status"],_ = json.Marshal(response.StatusCode)
 rendered,err:=json.Marshal(result);if err!=nil{return response.StatusCode,fmt.Errorf("%w: invalid JSON",ErrRefused)}
 _,err=out.Write(append(rendered,'\n'))
 if err!=nil{return response.StatusCode,err}
 return response.StatusCode,nil
}
