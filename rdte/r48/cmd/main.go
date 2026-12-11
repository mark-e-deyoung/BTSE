// R48 offline native libtorrent metainfo differential oracle, stdlib-only.
// Input is generated JSON on stdin; no network, grants or acquisition route.
package main
import(
 "bytes"
 "encoding/base64"
 "encoding/json"
 "fmt"
 "io"
 "os"
 metainfo "../../r47/metainfo"
 task "../../r26/task"
)
type request struct{InfoBase64 string;Plan task.PiecePlan}
func main(){
 if len(os.Args)!=1{fmt.Fprintln(os.Stderr,"R48 stdin-only fixture verifier");os.Exit(2)}
 raw,err:=io.ReadAll(io.LimitReader(os.Stdin,3<<20))
 if err!=nil||len(raw)>=3<<20{fmt.Fprintln(os.Stderr,"R48 input refused");os.Exit(3)}
 dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
 var q request
 if err=dec.Decode(&q);err!=nil{fmt.Fprintln(os.Stderr,"R48 malformed input");os.Exit(3)}
 var more any
 if err=dec.Decode(&more);err!=io.EOF{fmt.Fprintln(os.Stderr,"R48 extra data");os.Exit(3)}
 info,err:=base64.StdEncoding.Strict().DecodeString(q.InfoBase64)
 if err!=nil||len(info)==0||len(info)>2<<20{fmt.Fprintln(os.Stderr,"R48 raw info not valid");os.Exit(3)}
 layout,err:=metainfo.DecodeInfo(info)
 if err!=nil||metainfo.VerifyPlan(info,q.Plan)!=nil{fmt.Fprintln(os.Stderr,"R48 metainfo geometry refusal");os.Exit(4)}
 if err=json.NewEncoder(os.Stdout).Encode(map[string]any{
  "status":"CANONICAL_BEP3_V1_INFO_LAYOUT_MATCH",
  "info_hash":layout.InfoSHA1,"manifest_sha256":layout.ManifestSHA256,
  "file_count":len(layout.FileSizes),"piece_count":len(layout.PieceSHA1),
  "acquisition_api":false,"advisory_only":true,"network_access":false,
 });err!=nil{fmt.Fprintln(os.Stderr,"R48 output failure");os.Exit(5)}
}
