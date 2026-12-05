package fusion

// Test-only, generated fixtures. No production service, external swarm or real index.
import (
 "bytes"
 "crypto/sha1"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "io"
 "math"
 "math/rand"
 "net/http"
 "net/http/httptest"
 "reflect"
 "sort"
 "strings"
 "sync"
 "sync/atomic"
 "testing"
)

type observation struct {
 ID, Scope, Target, Vantage, Kind string
 Epoch, At, Until int
 Peers []string
}
type ledger struct {
 mu sync.Mutex
 records map[string]observation
}
func (l *ledger) add(e observation, scope string, epoch, now int) string {
 l.mu.Lock(); defer l.mu.Unlock()
 if scope == "" || e.Scope != scope || e.Epoch != epoch { return "DENIED" }
 if e.ID == "" || e.Target == "" || e.Vantage == "" || e.At < 0 || e.At > now || e.Until <= e.At { return "INVALID" }
 if e.Kind != "PEERS" && e.Kind != "EMPTY" && e.Kind != "UNKNOWN" { return "INVALID" }
 if (e.Kind == "PEERS") != (len(e.Peers)>0) { return "INVALID" }
 k:=scope+"/"+e.ID
 if old,ok:=l.records[k]; ok {
  if reflect.DeepEqual(old,e) { return "REPLAY" }; return "CONFLICT"
 }
 if now >= e.Until { return "EXPIRED" }
 e.Peers=append([]string(nil),e.Peers...)
 l.records[k]=e
 return "ADMITTED"
}
// Only newest per vantage may contribute to this time/scoped projection.
// Ambiguous equal timestamps with conflicting IDs are excluded.
func (l *ledger) view(scope,target string, epoch, now int) ([]string,int,int) {
 l.mu.Lock(); defer l.mu.Unlock()
 newest:=map[string]observation{}; ambiguous:=map[string]bool{}
 for _,e:=range l.records {
  if e.Scope!=scope || e.Target!=target || e.Epoch!=epoch || e.At>now { continue }
  old,ok:=newest[e.Vantage]
  if !ok || e.At>old.At { newest[e.Vantage]=e; ambiguous[e.Vantage]=false } else if e.At==old.At { ambiguous[e.Vantage]=true }
 }
 peers:=map[string]bool{}; known,unknown:=0,0
 for v,e:=range newest {
  if ambiguous[v] || now>=e.Until || e.Kind=="UNKNOWN" { unknown++; continue }
  known++
  for _,p:=range e.Peers { peers[p]=true }
 }
 var list []string
 for p:=range peers { list=append(list,p) }; sort.Strings(list)
 return list,known,unknown
}
func require(t *testing.T, ok bool, msg string) { t.Helper(); if !ok { t.Fatal(msg) } }
func TestAdmission(t *testing.T) {
 l:=&ledger{records:map[string]observation{}}
 a:=observation{"a","S","H","A","PEERS",1,10,30,[]string{"fixture1","fixture2"}}
 b:=observation{"b","S","H","B","PEERS",1,11,30,[]string{"fixture2","fixture3"}}
 expect:=func(e observation,s string,epoch,now int,want string){t.Helper();require(t,l.add(e,s,epoch,now)==want,want)}
 expect(a,"S",1,12,"ADMITTED"); expect(b,"S",1,12,"ADMITTED")
 p,k,u:=l.view("S","H",1,12); require(t,len(p)==3&&k==2&&u==0,"unique union")
 var wg sync.WaitGroup; statuses:=make(chan string,16)
 for i:=0;i<16;i++ { wg.Add(1);go func(){defer wg.Done();statuses<-l.add(a,"S",1,12)}() }; wg.Wait();close(statuses)
 for s:=range statuses{require(t,s=="REPLAY","concurrent replay")}
 bad:=a;bad.Peers=[]string{"poison"};expect(bad,"S",1,12,"CONFLICT")
 expect(a,"other",1,12,"DENIED");expect(a,"S",2,12,"DENIED")
 old:=a;old.ID="old";old.At=8;old.Peers=[]string{"obsolete"};expect(old,"S",1,12,"ADMITTED")
 p,k,u=l.view("S","H",1,12);require(t,len(p)==3&&k==2&&u==0,"out-of-order no regression")
 unknown:=a;unknown.ID="unknown";unknown.At=13;unknown.Kind="UNKNOWN";unknown.Peers=nil
 expect(unknown,"S",1,13,"ADMITTED")
 p,k,u=l.view("S","H",1,13);require(t,len(p)==2&&k==1&&u==1,"unknown not negative")
 empty:=b;empty.ID="empty";empty.At=14;empty.Kind="EMPTY";empty.Peers=nil
 expect(empty,"S",1,14,"ADMITTED");p,k,u=l.view("S","H",1,14);require(t,len(p)==0&&k==1&&u==1,"scoped empty not global death")
 p,k,u=l.view("S","H",1,30);require(t,len(p)==0&&k==0&&u==2,"expiry")
 expired:=a;expired.ID="expired";expect(expired,"S",1,30,"EXPIRED")
 p,k,u=l.view("other","H",1,12);require(t,len(p)==0&&k==0&&u==0,"scope isolation")
 p,k,u=l.view("S","H",2,12);require(t,len(p)==0&&k==0&&u==0,"epoch isolation")
 p,k,u=l.view("S","other",1,12);require(t,len(p)==0&&k==0&&u==0,"target isolation")
 tie:=b;tie.ID="tie";tie.At=14;expect(tie,"S",1,14,"ADMITTED")
 p,k,u=l.view("S","H",1,14);require(t,len(p)==0&&k==0&&u==2,"conflicting simultaneous evidence")
 require(t,len(l.records)==6,"retain history including negative observations")
 t.Log("FUSION_ADMISSION: immutable history=6, replay=16, union=3, scope/epoch/target/expiry/conflict/empty/unknown gates PASS")
}

type importRecord struct {
 InfoHash string `json:"infoHash"`
 Name string `json:"name"`
 Size int `json:"size"`
 Source string `json:"source"`
}
// The input is a generated canonical v1 info dictionary, not a general bencode parser.
// The fixture itself binds name and size to bytes. No untrusted display metadata.
func fixtureInfo(name string,size int) []byte {
 return []byte(fmt.Sprintf("d6:lengthi%de4:name%d:%s12:piece lengthi16384e6:pieces20:00000000000000000000e",size,len(name),name))
}
func projectFixture(hash string, raw []byte, name string,size int, authorized bool) (importRecord,bool) {
 if !authorized || name!="generated-fixture" || size!=32 || !bytes.Equal(raw,fixtureInfo(name,size)) { return importRecord{},false }
 h:=sha1.Sum(raw); if hex.EncodeToString(h[:])!=hash { return importRecord{},false }
 return importRecord{hash,name,size,"btse-recon"},true
}
func TestProjection(t *testing.T) {
 raw:=fixtureInfo("generated-fixture",32);h:=sha1.Sum(raw);hash:=hex.EncodeToString(h[:])
 rec,ok:=projectFixture(hash,raw,"generated-fixture",32,true);require(t,ok,"verified fixture")
 _,ok=projectFixture(strings.Repeat("0",40),raw,"generated-fixture",32,true);require(t,!ok,"hash mismatch")
 _,ok=projectFixture(hash,append([]byte("x"),raw...),"generated-fixture",32,true);require(t,!ok,"altered metadata")
 _,ok=projectFixture(hash,raw,"forged",32,true);require(t,!ok,"forged display fields")
 _,ok=projectFixture(hash,raw,"generated-fixture",32,false);require(t,!ok,"unauthorized projection")
 var calls,applied atomic.Int32
 // Simulated import API: apply, then deliberately return ambiguous failure.
 // The mock has an independent readback witness; real index idempotency NOT assumed.
 srv:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.Path!="/import" || r.Method!="POST" { http.NotFound(w,r);return }
  calls.Add(1); var got importRecord
  if json.NewDecoder(r.Body).Decode(&got)!=nil || got!=rec {http.Error(w,"invalid",400);return}
  applied.Add(1);http.Error(w,"synthetic lost acknowledgement",503)
 }));defer srv.Close()
 data,err:=json.Marshal(rec);if err!=nil{t.Fatal(err)}
 var keys map[string]any;if err=json.Unmarshal(data,&keys);err!=nil{t.Fatal(err)}
 require(t,len(keys)==4,"only whitelisted fields")
 resp,err:=srv.Client().Post(srv.URL+"/import","application/json",bytes.NewReader(append(data,'\n')));if err!=nil{t.Fatal(err)}
 io.Copy(io.Discard,resp.Body);resp.Body.Close()
 require(t,resp.StatusCode==503,"ambiguous effect")
 // Outbox decision: mark uncertain; operator/qualified readback required; no retry.
 require(t,calls.Load()==1&&applied.Load()==1,"independent mock effect once")
 t.Log("FUSION_PROJECTION: v1 hash check, source/field whitelist, authorization, ambiguity witness=1 effect/1 call PASS; no payload proof")
}
func TestSampling(t *testing.T) {
 // Known synthetic population: high-interest stratum 40/50 live, low-interest 10/50.
 // Same 20 observations per arm; simple random vs targeted 18+2. No live data.
 population:=make([]int,100);for i:=0;i<40;i++{population[i]=1};for i:=50;i<60;i++{population[i]=1}
 for _,seed:=range []int64{17,83,201} {
  rng:=rand.New(rand.NewSource(seed))
  var randomMean,targetMean,weightedMean,randomMSE,targetMSE,weightedMSE float64
  for i:=0;i<1000;i++ {
   r:=rng.Perm(100);a:=rng.Perm(50);b:=rng.Perm(50)
   rs,hi,lo:=0,0,0
   for _,j:=range r[:20]{rs+=population[j]}
   for _,j:=range a[:18]{hi+=population[j]}
   for _,j:=range b[:2]{lo+=population[50+j]}
   x:=float64(rs)/20;y:=float64(hi+lo)/20;z:=(float64(hi)/18+float64(lo)/2)/2
   randomMean+=x;targetMean+=y;weightedMean+=z
   randomMSE+=(x-.5)*(x-.5);targetMSE+=(y-.5)*(y-.5);weightedMSE+=(z-.5)*(z-.5)
  }
  randomMean/=1000;targetMean/=1000;weightedMean/=1000
  require(t,math.Abs(randomMean-.5)<.03,"random sample baseline")
  require(t,targetMean>.70&&targetMean<.78,"target yield and biased prevalence")
  require(t,math.Abs(weightedMean-.5)<.04,"known-stratum correction")
  require(t,targetMSE>randomMSE&&targetMSE>weightedMSE,"naive pooled bias penalty")
  t.Logf("FUSION_SAMPLING seed=%d n=1000 random=%.4f targeted=%.4f weighted=%.4f MSE random=%.5f targeted=%.5f weighted=%.5f",seed,randomMean,targetMean,weightedMean,randomMSE/1000,targetMSE/1000,weightedMSE/1000)
 }
}
