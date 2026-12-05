// Public synthetic, actual upstream UDP traversal under a bounded observation plan.
// This is an experimental consumer contract, not production admission authority.
package dht_test

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"reflect"
	"sort"
	"testing"
	"time"

	dht "github.com/anacrolix/dht/v2"
	"github.com/anacrolix/dht/v2/krpc"
)

type btseObservation struct {
	Vantage string `json:"vantage"`
	Epoch int `json:"epoch"`
	Scope string `json:"scope"`
	NodeID string `json:"node_id"`
	Target string `json:"target"`
	ObservedAt int64 `json:"observed_at_ms"`
	ExpiresAt int64 `json:"expires_at_ms"`
	Outcome string `json:"outcome"`
	Peers []string `json:"peers"`
	Contacted uint32 `json:"contacted"`
	Replies int `json:"replies"`
	PayloadVerified bool `json:"payload_verified"`
}
type btseCase struct {
	Name string
	Vantages int
	Budget int
	FixedTotal bool
}

func btseAggregate(rows []btseObservation, scope, target string, now int64, epochs map[string]int) []string {
	set:=map[string]bool{}
	for _,r:=range rows {
		if r.Scope!=scope || r.Target!=target || r.ObservedAt>now || r.ExpiresAt<=now || epochs[r.Vantage]!=r.Epoch || r.Outcome!="PEER_ENDPOINTS_OBSERVED" {continue}
		for _,p:=range r.Peers {set[p]=true}
	}
	out:=make([]string,0,len(set))
	for p:=range set {out=append(out,p)}
	sort.Strings(out)
	return out
}
func btseObservationFromNode(t *testing.T,n fixtureNode,v string,epoch int,scope string,hash [20]byte) btseObservation {
	t.Helper()
	// Source v2.25.0 shares DefaultSendLimiter (250/s, burst 25)
	// among both fixture observers and responders. Pace below that
	// bound; never replace the limiter or increase real network rates.
	time.Sleep(25*time.Millisecond)
	peers,replies,contacted:=observe(t,n,hash)
	state:="UNKNOWN_TRANSPORT"
	if replies>0 {state="EMPTY_SAMPLE"}
	if len(peers)>0 {state="PEER_ENDPOINTS_OBSERVED"}
	now:=time.Now().UnixMilli()
	id:=n.server.ID()
	return btseObservation{Vantage:v,Epoch:epoch,Scope:scope,NodeID:hex.EncodeToString(id[:]),Target:hex.EncodeToString(hash[:]),ObservedAt:now,ExpiresAt:now+60000,Outcome:state,Peers:peers,Contacted:contacted,Replies:replies,PayloadVerified:false}
}

func TestBTSEObservationBudgetDOE(t *testing.T) {
	interfaces,err:=net.Interfaces()
	if err!=nil {t.Fatal(err)}
	for _,i:=range interfaces {if i.Name!="lo" {t.Fatalf("fixture namespace not loopback-only: %s",i.Name)}}
	hash:=sha1.Sum([]byte("generated-only-doe-content"))
	empty:=sha1.Sum([]byte("generated-only-doe-empty"))
	p:=func(last byte)krpc.NodeAddr{return krpc.NodeAddr{IP:net.IPv4(203,0,113,last).To4(),Port:41000}}
	responders:=[]fixtureNode{
		node(t,"doe-responder-a","127.0.0.2",false,nil,[]krpc.NodeAddr{p(10),p(11)},hash),
		node(t,"doe-responder-b","127.0.0.3",false,nil,[]krpc.NodeAddr{p(11),p(12)},hash),
		node(t,"doe-responder-c","127.0.0.4",false,nil,[]krpc.NodeAddr{p(12),p(13)},hash),
	}
	observers:=make([]fixtureNode,3)
	epochs:=map[string]int{"a":1,"b":1,"c":1}
	ids:=map[[20]byte]bool{}
	for i,r:=range responders {
		observers[i]=node(t,fmt.Sprintf("doe-observer-%d",i),fmt.Sprintf("127.0.0.%d",i+5),true,[]dht.Addr{r.addr},nil,hash)
		id:=observers[i].server.ID()
		if ids[id] {t.Fatal("observer identity reused")}
		ids[id]=true
	}
	cases:=[]btseCase{{"fixed-total-1",1,6,true},{"fixed-total-2",2,6,true},{"fixed-total-3",3,6,true},{"fixed-per-vantage-1",1,2,false},{"fixed-per-vantage-2",2,4,false},{"fixed-per-vantage-3",3,6,false}}
	// Reproducible order randomization (not a statistical internet sample).
	rand.New(rand.NewSource(20261205)).Shuffle(len(cases),func(i,j int){cases[i],cases[j]=cases[j],cases[i]})
	knownTarget:=hex.EncodeToString(hash[:])
	for _,c:=range cases {
		before:=make([]int,3)
		for i,r:=range responders {before[i],_,_=r.w.snapshot()}
		rows:=make([]btseObservation,0,c.Budget)
		start:=time.Now()
		for q:=0;q<c.Budget;q++ {
			i:=q%c.Vantages
			r:=btseObservationFromNode(t,observers[i],string(rune('a'+i)),1,"fixture-scope",hash)
			if r.Contacted!=1 || r.Replies!=1 || r.Outcome!="PEER_ENDPOINTS_OBSERVED" || r.PayloadVerified {t.Fatalf("query outside fixture budget or invalid evidence: %+v",r)}
			rows=append(rows,r)
		}
		count:=0
		for i,r:=range responders {after,ro,writes:=r.w.snapshot();if after!=ro||writes!=0 {t.Fatal("unexpected non-passive query")};count+=after-before[i]}
		union:=btseAggregate(rows,"fixture-scope",knownTarget,time.Now().UnixMilli(),epochs)
		if count!=c.Budget || len(union)!=c.Vantages+1 {t.Fatalf("incorrect independent query witness or union %s count=%d union=%v",c.Name,count,union)}
		payload:=map[string]any{"schema":"btse.synthetic-observation-doe/v1","case":c.Name,"vantages":c.Vantages,"planned_queries":c.Budget,"observed_queries":count,"fixed_total":c.FixedTotal,"inter_query_pacing_ms":25,"unique_peers":len(union),"union":union,"elapsed_ms":time.Since(start).Milliseconds(),"observations":rows}
		b,err:=json.Marshal(payload);if err!=nil{t.Fatal(err)}
		fmt.Printf("BTSE_DOE %s\n",b)
	}
	// Explicit evidence boundary: no packet response is not an empty sample;
	// an empty responder is not a global negative.
	emptyRow:=btseObservationFromNode(t,observers[0],"a",1,"fixture-scope",empty)
	if emptyRow.Outcome!="EMPTY_SAMPLE" || emptyRow.Replies==0 || len(emptyRow.Peers)!=0 {t.Fatal("empty response classification")}
	silent,err:=net.ListenPacket("udp4","127.0.0.8:0")
	if err!=nil {t.Fatal(err)}
	t.Cleanup(func(){silent.Close()})
	z:=node(t,"doe-silent","127.0.0.9",true,[]dht.Addr{dht.NewAddr(silent.LocalAddr())},nil,hash)
	unknown:=btseObservationFromNode(t,z,"a",1,"fixture-scope",hash)
	if unknown.Outcome!="UNKNOWN_TRANSPORT" || unknown.Replies!=0 {t.Fatal("silent observation classification")}
	good:=btseObservationFromNode(t,observers[0],"a",1,"fixture-scope",hash)
	now:=time.Now().UnixMilli()
	stale:=good;stale.ExpiresAt=now;stale.Peers=[]string{"203.0.113.99:41000"}
	wrongScope:=good;wrongScope.Scope="other";wrongScope.Peers=[]string{"203.0.113.98:41000"}
	oldEpoch:=good;oldEpoch.Epoch=0;oldEpoch.Peers=[]string{"203.0.113.97:41000"}
	wrongTarget:=good;wrongTarget.Target=hex.EncodeToString(empty[:]);wrongTarget.Peers=[]string{"203.0.113.96:41000"}
	if got:=btseAggregate([]btseObservation{good,stale,wrongScope,oldEpoch,wrongTarget,unknown,emptyRow},"fixture-scope",knownTarget,now,epochs);!reflect.DeepEqual(got,[]string{"203.0.113.10:41000","203.0.113.11:41000"}) {t.Fatalf("inadmissible evidence contamination: %v",got)}
	for _,r:=range responders {if len(r.store.GetPeers(hash))!=2 {t.Fatal("peer store mutated")}}
	fmt.Println("BTSE_DOE_BOUNDARY empty_vs_unknown=true stale_scope_epoch_target_excluded=true writes=0 payload_verified=false")
}
