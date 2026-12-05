// Public, generated-only interoperability test for the exact upstream library.
// Copied into a temporary public upstream checkout at test time; not a fork.
package dht_test

import (
	"crypto/sha1"
	"fmt"
	"net"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	dht "github.com/anacrolix/dht/v2"
	"github.com/anacrolix/dht/v2/krpc"
	peerstore "github.com/anacrolix/dht/v2/peer-store"
)

type witness struct {
	mu sync.Mutex
	queries int
	readOnly int
	writes int
}

func (w *witness) observe(q *krpc.Msg, _ net.Addr) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if q.Q == "get_peers" {
		w.queries++
		if q.ReadOnly { w.readOnly++ }
	}
	if q.Q == "announce_peer" || q.Q == "put" { w.writes++ }
	return true
}
func (w *witness) snapshot() (int,int,int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.queries,w.readOnly,w.writes
}

type fixtureNode struct {
	server *dht.Server
	addr dht.Addr
	store *peerstore.InMemory
	w *witness
}

func node(t *testing.T, label, addr string, passive bool, starts []dht.Addr, peers []krpc.NodeAddr, hash [20]byte) fixtureNode {
	t.Helper()
	c, err := net.ListenPacket("udp4",addr+":0")
	if err != nil { t.Fatal(err) }
	store := new(peerstore.InMemory)
	for _,p := range peers { store.AddPeer(hash,p) }
	w := new(witness)
	id := sha1.Sum([]byte("generated-fixture:"+label))
	cfg := &dht.ServerConfig{
		Conn:c, NodeId:id, Passive:passive, NoSecurity:true,
		StartingNodes:func()([]dht.Addr,error){return starts,nil},
		PeerStore:store, OnQuery:w.observe,
		DefaultWant:[]krpc.Want{krpc.WantNodes},
		QueryResendDelay:func()time.Duration{return 100*time.Millisecond},
	}
	s,err:=dht.NewServer(cfg)
	if err!=nil { c.Close();t.Fatal(err) }
	t.Cleanup(s.Close)
	return fixtureNode{s,dht.NewAddr(c.LocalAddr()),store,w}
}

func observe(t *testing.T,n fixtureNode, hash [20]byte)([]string,int,uint32) {
	t.Helper()
	// No AnnouncePeer option: read-only traversal; separate from acquisition.
	a,err:=n.server.AnnounceTraversal(hash)
	if err!=nil {t.Fatal(err)}
	defer a.Close()
	seen:=map[string]bool{}
	replies:=0
	deadline:=time.NewTimer(8*time.Second)
	defer deadline.Stop()
	for {
		select {
		case v,ok:=<-a.Peers:
			if !ok {
				out:=make([]string,0,len(seen))
				for p:=range seen {out=append(out,p)}
				sort.Strings(out)
				return out,replies,a.NumContacted()
			}
			replies++
			for _,p:=range v.Peers { seen[p.String()]=true }
		case <-deadline.C:
			a.Close()
			t.Fatal("bounded traversal timeout")
		}
	}
}

func TestBTSEPassiveReconnaissance(t *testing.T) {
	interfaces,err:=net.Interfaces()
	if err!=nil {t.Fatal(err)}
	for _,i:=range interfaces {if i.Name!="lo" {t.Fatalf("fixture namespace not loopback-only: %s",i.Name)}}
	hash:=sha1.Sum([]byte("generated-only-content"))
	empty:=sha1.Sum([]byte("generated-only-empty"))
	p:=func(last byte)krpc.NodeAddr{return krpc.NodeAddr{IP:net.IPv4(203,0,113,last).To4(),Port:41000}}
	a:=node(t,"responder-a","127.0.0.2",false,nil,[]krpc.NodeAddr{p(10),p(11)},hash)
	b:=node(t,"responder-b","127.0.0.3",false,nil,[]krpc.NodeAddr{p(11),p(12)},hash)
	emptyA:=node(t,"empty-a","127.0.0.4",false,nil,nil,hash)
	emptyB:=node(t,"empty-b","127.0.0.5",false,nil,nil,hash)
	x:=node(t,"observer-a","127.0.0.6",true,[]dht.Addr{a.addr,emptyA.addr},nil,hash)
	y:=node(t,"observer-b","127.0.0.7",true,[]dht.Addr{b.addr,emptyB.addr},nil,hash)
	if x.server.ID()==y.server.ID() {t.Fatal("observer identity coalesced")}
	pa,ra,ca:=observe(t,x,hash)
	pb,rb,cb:=observe(t,y,hash)
	if !reflect.DeepEqual(pa,[]string{"203.0.113.10:41000","203.0.113.11:41000"}) ||
	   !reflect.DeepEqual(pb,[]string{"203.0.113.11:41000","203.0.113.12:41000"}) {t.Fatalf("unexpected peer sets: %v %v",pa,pb)}
	if ra<2 || rb<2 || ca<2 || cb<2 {t.Fatalf("expected actual responses/contact from both starting nodes: %d %d %d %d",ra,rb,ca,cb)}
	pe,er,ec:=observe(t,x,empty)
	if len(pe)!=0 || er==0 || ec==0 {t.Fatal("empty sample not independently observed")}
	silent,err:=net.ListenPacket("udp4","127.0.0.8:0")
	if err!=nil {t.Fatal(err)}
	t.Cleanup(func(){silent.Close()})
	z:=node(t,"observer-silent","127.0.0.9",true,[]dht.Addr{dht.NewAddr(silent.LocalAddr())},nil,hash)
	pz,zr,zc:=observe(t,z,hash)
	if len(pz)!=0 || zr!=0 || zc==0 {t.Fatalf("silent traversal must remain unknown: peers=%v replies=%d attempts=%d",pz,zr,zc)}
	for i,n:=range []fixtureNode{a,b,emptyA,emptyB} {
		q,ro,w:=n.w.snapshot()
		if q<1 || q!=ro || w!=0 {t.Fatalf("responder %d did not see exclusively passive read-only queries: %d %d %d",i,q,ro,w)}
	}
	if len(a.store.GetPeers(hash))!=2 || len(b.store.GetPeers(hash))!=2 || len(emptyA.store.GetPeers(hash))!=0 || len(emptyB.store.GetPeers(hash))!=0 {t.Fatal("peer stores changed")}
	for _,n:=range []fixtureNode{x,y,z} {if n.server.Stats().SuccessfulOutboundAnnouncePeerQueries!=0 {t.Fatal("unexpected announce")}}
	fmt.Printf("BTSE_WITNESS passive=true peer_sets=2,2 union=3 known_replies=%d,%d known_contacted=%d,%d empty_replies=%d silent_replies=%d writes=0\n",ra,rb,ca,cb,er,zr)
}
