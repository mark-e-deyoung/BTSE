package main

// Actual upstream queries exercise the socket admission boundary against
// independently observed loopback-only responders. No external traffic.
import (
	"context"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dht "github.com/anacrolix/dht/v2"
	"github.com/anacrolix/dht/v2/krpc"
	peerstore "github.com/anacrolix/dht/v2/peer-store"
)

var testHash=sha1.Sum([]byte("generated-budget-admission-fixture"))
type packetWitness struct {
	queries atomic.Int64
	writes atomic.Int64
	readonly atomic.Int64
}

func responder(t *testing.T, label string) (dht.Addr,*packetWitness) {
	t.Helper()
	c,err:=net.ListenPacket("udp4","127.0.0.1:0")
	if err!=nil {t.Fatal(err)}
	w:=new(packetWitness)
	store:=new(peerstore.InMemory)
	store.AddPeer(testHash,krpc.NodeAddr{IP:net.IPv4(203,0,113,10).To4(),Port:41000})
	s,err:=dht.NewServer(&dht.ServerConfig{Conn:c,NodeId:sha1.Sum([]byte(label)),NoSecurity:true,PeerStore:store,WaitToReply:true,
		StartingNodes:func()([]dht.Addr,error){return nil,fmt.Errorf("no public bootstrap")},
		OnQuery:func(q *krpc.Msg,_ net.Addr)bool{
			w.queries.Add(1)
			if q.ReadOnly {w.readonly.Add(1)}
			if q.Q=="put"||q.Q=="announce_peer" {w.writes.Add(1)}
			return true
		},
	})
	if err!=nil {c.Close();t.Fatal(err)}
	t.Cleanup(s.Close)
	return dht.NewAddr(c.LocalAddr()),w
}
func observer(t *testing.T, label string, a allowance) (*dht.Server,*guardedConn) {
	t.Helper()
	c,err:=net.ListenPacket("udp4","127.0.0.1:0")
	if err!=nil {t.Fatal(err)}
	g:=&guardedConn{PacketConn:c,allow:a,epoch:a.Epoch}
	s,err:=dht.NewServer(&dht.ServerConfig{Conn:g,NodeId:sha1.Sum([]byte(label)),Passive:true,NoSecurity:true,
		StartingNodes:func()([]dht.Addr,error){return nil,fmt.Errorf("no public bootstrap")},
		QueryResendDelay:func()time.Duration{return 150*time.Millisecond},
	})
	if err!=nil {c.Close();t.Fatal(err)}
	t.Cleanup(s.Close)
	return s,g
}
func query(s *dht.Server, dst dht.Addr, method string, hash [20]byte, tries int) bool {
	ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second)
	defer cancel()
	r:=s.Query(ctx,dst,method,dht.QueryInput{MsgArgs:krpc.MsgArgs{InfoHash:krpc.ID(hash),Want:[]krpc.Want{krpc.WantNodes}},NumTries:tries})
	return r.ToError()==nil && r.Reply.R!=nil && r.Reply.Y=="r"
}
func TestBTSEObservationAdmission(t *testing.T) {
	ifaces,err:=net.Interfaces()
	if err!=nil {t.Fatal(err)}
	for _,i:=range ifaces {if i.Name!="lo"{t.Fatalf("non-fixture network interface: %s",i.Name)}}
	target,w:=responder(t,"budget-sink-a")
	other,ow:=responder(t,"budget-sink-b")
	allow:=func(packets,bytes int)allowance{return allowance{Target:target.String(),Hash:testHash,MaxPackets:packets,MaxBytes:bytes,Deadline:time.Now().Add(10*time.Second),Epoch:7}}
	report:=func(name string,g *guardedConn,initial int64,successes int) {
		t.Helper()
		x:=g.Snapshot()
		delta:=w.queries.Load()-initial
		if int64(x.SentPackets)!=delta {t.Fatalf("actual packet witness mismatch %s: %+v sink=%d",name,x,delta)}
		if x.ReservedPackets>g.allow.MaxPackets || x.ReservedBytes>g.allow.MaxBytes || x.SentPackets>x.ReservedPackets {t.Fatal("budget overspent")}
		out:=map[string]any{"schema":"btse.socket-admission/v1","case":name,"accounting":x,"sink_queries":delta,"successful_queries":successes}
		b,err:=json.Marshal(out);if err!=nil {t.Fatal(err)}
		fmt.Printf("BTSE_ADMISSION %s\n",b)
	}
	t.Run("concurrent-two-packet-cap",func(t *testing.T){
		before:=w.queries.Load()
		s,g:=observer(t,"observer-concurrent",allow(2,4096))
		gate:=make(chan struct{})
		var wg sync.WaitGroup
		var successes atomic.Int64
		for i:=0;i<8;i++ {
			wg.Add(1)
			go func(){defer wg.Done();<-gate;if query(s,target,"get_peers",testHash,1){successes.Add(1)}}()
		}
		close(gate);wg.Wait()
		x:=g.Snapshot()
		if successes.Load()!=2 || x.ReservedPackets!=2 || x.SentPackets!=2 || x.DeniedBudget!=6 {t.Fatalf("unexpected concurrent accounting: %+v successes=%d",x,successes.Load())}
		report("concurrent-two-packet-cap",g,before,int(successes.Load()))
	})
	time.Sleep(100*time.Millisecond)
	t.Run("byte-cap",func(t *testing.T){
		before:=w.queries.Load();s,g:=observer(t,"observer-byte",allow(5,1))
		if query(s,target,"get_peers",testHash,1) || g.Snapshot().DeniedBudget==0 {t.Fatal("byte cap failed")}
		report("byte-cap",g,before,0)
	})
	time.Sleep(100*time.Millisecond)
	t.Run("expired",func(t *testing.T){
		before:=w.queries.Load();a:=allow(5,4096);a.Deadline=time.Now().Add(-time.Second)
		s,g:=observer(t,"observer-expiry",a)
		if query(s,target,"get_peers",testHash,1) || g.Snapshot().DeniedExpiry==0 {t.Fatal("expired allowance used")}
		report("expired",g,before,0)
	})
	time.Sleep(100*time.Millisecond)
	t.Run("stale-epoch",func(t *testing.T){
		before:=w.queries.Load();s,g:=observer(t,"observer-epoch",allow(5,4096));g.AdvanceEpoch(8)
		if query(s,target,"get_peers",testHash,1) || g.Snapshot().DeniedEpoch==0 {t.Fatal("stale epoch accepted")}
		report("stale-epoch",g,before,0)
	})
	time.Sleep(100*time.Millisecond)
	t.Run("revoke-existing-observer",func(t *testing.T){
		before:=w.queries.Load();s,g:=observer(t,"observer-revoke",allow(5,4096))
		if !query(s,target,"get_peers",testHash,1) {t.Fatal("positive control failed")}
		g.Revoke()
		if query(s,target,"get_peers",testHash,1) || g.Snapshot().DeniedEpoch==0 {t.Fatal("revoked observer emitted")}
		report("revoke-existing-observer",g,before,1)
	})
	time.Sleep(100*time.Millisecond)
	t.Run("target-and-method-scope",func(t *testing.T){
		before:=w.queries.Load();s,g:=observer(t,"observer-scope",allow(8,4096))
		wrong:=sha1.Sum([]byte("wrong-generated-target"))
		if query(s,other,"get_peers",testHash,1)||query(s,target,"get_peers",wrong,1)||query(s,target,"announce_peer",testHash,1) {t.Fatal("out-of-scope query accepted")}
		if g.Snapshot().DeniedPolicy!=3 || ow.queries.Load()!=0 {t.Fatal("wrong endpoint/hash/method escaped scope")}
		report("target-and-method-scope",g,before,0)
	})
	time.Sleep(100*time.Millisecond)
	t.Run("silent-retry-budget",func(t *testing.T){
		c,err:=net.ListenPacket("udp4","127.0.0.1:0")
		if err!=nil{t.Fatal(err)}
		defer c.Close()
		a:=allow(1,4096);a.Target=c.LocalAddr().String()
		s,g:=observer(t,"observer-silent",a)
		// The upstream library may attempt a retry, but only one datagram
		// may cross this socket boundary, including uncertain outcomes.
		if query(s,dht.NewAddr(c.LocalAddr()),"get_peers",testHash,4) {t.Fatal("silent peer claimed response")}
		x:=g.Snapshot()
		if x.SentPackets!=1 || x.ReservedPackets!=1 || x.DeniedBudget==0 {t.Fatalf("retry budget not enforced: %+v",x)}
		if err:=c.SetReadDeadline(time.Now().Add(200*time.Millisecond));err!=nil {t.Fatal(err)}
		var buf [4096]byte
		n,_,err:=c.ReadFrom(buf[:]);if err!=nil||n==0{t.Fatal("independent silent sink did not receive admitted datagram")}
		_,_,err=c.ReadFrom(buf[:]);if err==nil{t.Fatal("silent sink received extra datagram")}
		out:=map[string]any{"schema":"btse.socket-admission/v1","case":"silent-retry-budget","accounting":x,"sink_queries":1,"successful_queries":0}
		b,_:=json.Marshal(out);fmt.Printf("BTSE_ADMISSION %s\n",b)
	})
	if w.writes.Load()!=0 || ow.writes.Load()!=0 || w.readonly.Load()!=w.queries.Load() {t.Fatal("non-passive or state-changing query reached sink")}
	fmt.Println("BTSE_ADMISSION_BOUNDARY read_only=true no_write=true")
}
