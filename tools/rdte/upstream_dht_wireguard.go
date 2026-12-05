package main

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"sync"
	"time"

	dht "github.com/anacrolix/dht/v2"
	"github.com/anacrolix/dht/v2/krpc"
	peerstore "github.com/anacrolix/dht/v2/peer-store"
)

var known=sha1.Sum([]byte("btse-r17-generated-fixture"))
var empty=sha1.Sum([]byte("btse-r17-generated-empty"))
func idFor(label,ip string) krpc.ID {
	id:=krpc.ID(sha1.Sum([]byte("generated-only:"+label)))
	dht.SecureNodeId(&id,net.ParseIP(ip))
	return id
}
func fatal(err error) {
	if err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}
func main() {
	mode:=flag.String("mode","","serve or observe")
	lane:=flag.String("lane","","a or b")
	family:=flag.Int("family",4,"synthetic address family")
	target:=flag.String("target","","controlled endpoint")
	inner:=flag.String("inner","","attested synthetic observer address")
	phase:=flag.String("phase","","observation instance")
	kind:=flag.String("kind","known","known or empty")
	logpath:=flag.String("log","","private fixture witness path")
	flag.Parse()
	if (*lane!="a" && *lane!="b") || (*family!=4 && *family!=6) {fatal(fmt.Errorf("invalid fixture inputs"))}
	want:=krpc.WantNodes
	netw:="udp4"
	wildcard:="0.0.0.0:0"
	if *family==6 {netw="udp6";wildcard="[::]:0";want=krpc.WantNodes6}
	address,err:=net.ResolveUDPAddr(netw,*target);fatal(err)
	if !address.IP.Equal(net.ParseIP("198.18.0.2")) && !address.IP.Equal(net.ParseIP("fd00:13::2")) {fatal(fmt.Errorf("non-fixture target"))}
	if address.Port!=19082 {fatal(fmt.Errorf("non-fixture port"))}
	expectedSource:=net.ParseIP(*inner)
	if expectedSource==nil {fatal(fmt.Errorf("missing fixture identity"))}
	if *mode=="serve" {
		conn,err:=net.ListenPacket(netw,*target);fatal(err)
		store:=new(peerstore.InMemory)
		ends:=[]int{10,11}
		if *lane=="b" {ends=[]int{11,12}}
		for _,i:=range ends {
			ip:=net.ParseIP(fmt.Sprintf("203.0.113.%d",i)).To4()
			if *family==6 {ip=net.ParseIP(fmt.Sprintf("2001:db8:20::%x",i)).To16()}
			store.AddPeer(known,krpc.NodeAddr{IP:ip,Port:41000})
		}
		f,err:=os.OpenFile(*logpath,os.O_CREATE|os.O_WRONLY|os.O_APPEND,0600);fatal(err)
		var mu sync.Mutex
		id:=idFor("responder-"+*lane,address.IP.String())
		s,err:=dht.NewServer(&dht.ServerConfig{Conn:conn,NodeId:id,NoSecurity:false,PeerStore:store,DefaultWant:[]krpc.Want{want},WaitToReply:true,
			StartingNodes:func()([]dht.Addr,error){return nil,fmt.Errorf("public bootstrap prohibited")},
			OnQuery:func(q *krpc.Msg,source net.Addr)bool{
				ua,ok:=source.(*net.UDPAddr)
				if !ok || q.A==nil {return false}
				secure:=dht.NodeIdSecure([20]byte(q.A.ID),ua.IP)
				accepted:=q.Q=="get_peers" && q.ReadOnly && secure && ua.IP.Equal(expectedSource) && (q.A.InfoHash==krpc.ID(known)||q.A.InfoHash==krpc.ID(empty))
				mu.Lock()
				_ = json.NewEncoder(f).Encode(map[string]any{"source":ua.IP.String(),"node_id":hex.EncodeToString(q.A.ID[:]),"method":q.Q,"read_only":q.ReadOnly,"secure_id":secure,"accepted":accepted})
				_ = f.Sync()
				mu.Unlock()
				return accepted
			},
		});fatal(err)
		defer s.Close()
		fmt.Println("BTSE_READY")
		select{}
	}
	if *mode!="observe" {fatal(fmt.Errorf("invalid mode"))}
	hash:=known
	if *kind=="empty" {hash=empty} else if *kind!="known" {fatal(fmt.Errorf("invalid kind"))}
	conn,err:=net.ListenPacket(netw,wildcard);fatal(err)
	g:=&guardedConn{PacketConn:conn,epoch:1,allow:allowance{Target:address.String(),Hash:hash,MaxPackets:2,MaxBytes:2048,Deadline:time.Now().Add(4*time.Second),Epoch:1}}
	id:=idFor("observer-"+*lane+"-"+*phase,*inner)
	s,err:=dht.NewServer(&dht.ServerConfig{Conn:g,NodeId:id,NoSecurity:false,Passive:true,PublicIP:expectedSource,DefaultWant:[]krpc.Want{want},QueryResendDelay:func()time.Duration{return 180*time.Millisecond},
		StartingNodes:func()([]dht.Addr,error){return []dht.Addr{dht.NewAddr(address)},nil},
	});fatal(err)
	defer s.Close()
	a,err:=s.AnnounceTraversal(hash);fatal(err)
	defer a.Close()
	seen:=map[string]bool{}
	replies:=0
	deadline:=time.NewTimer(4*time.Second);defer deadline.Stop()
	finished:=false
	for !finished {
		select {
		case v,ok:=<-a.Peers:
			if !ok {finished=true;break}
			if !dht.NodeIdSecure([20]byte(v.NodeInfo.ID),v.NodeInfo.Addr.IP) {continue}
			replies++
			for _,p:=range v.Peers {seen[p.String()]=true}
		case <-deadline.C:
			a.Close()
			finished=true
		}
	}
	peers:=make([]string,0,len(seen))
	for p:=range seen {peers=append(peers,p)}
	sort.Strings(peers)
	state:="UNKNOWN_TRANSPORT"
	if replies>0 {state="EMPTY_SAMPLE"}
	if len(peers)>0 {state="PEER_ENDPOINTS_OBSERVED"}
	g.Revoke()
	fatal(json.NewEncoder(os.Stdout).Encode(map[string]any{"vantage":*lane,"phase":*phase,"family":*family,"node_id":hex.EncodeToString(id[:]),"secure_id":dht.NodeIdSecure([20]byte(id),expectedSource),"outcome":state,"replies":replies,"peers":peers,"contacted":a.NumContacted(),"accounting":g.Snapshot(),"payload_verified":false,"announces":s.Stats().SuccessfulOutboundAnnouncePeerQueries}))
}
