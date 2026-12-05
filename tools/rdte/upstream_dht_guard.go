package main

// Experimental fail-closed datagram admission around an existing DHT library.
// This is not a replacement for the external network enforcement boundary.
import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/anacrolix/dht/v2/krpc"
	"github.com/anacrolix/torrent/bencode"
)

type allowance struct {
	Target string
	Hash [20]byte
	MaxPackets int
	MaxBytes int
	Deadline time.Time
	Epoch uint64
}

type accounting struct {
	Attempts int
	ReservedPackets int
	ReservedBytes int
	SentPackets int
	SentBytes int
	DeniedPolicy int
	DeniedBudget int
	DeniedExpiry int
	DeniedEpoch int
	TransportErrors int
}

type guardedConn struct {
	net.PacketConn
	mu sync.Mutex
	allow allowance
	epoch uint64
	revoked bool
	stats accounting
}

func (g *guardedConn) Revoke() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.revoked=true
}
func (g *guardedConn) AdvanceEpoch(epoch uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.epoch=epoch
}
func (g *guardedConn) Snapshot() accounting {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stats
}
func (g *guardedConn) WriteTo(p []byte, addr net.Addr)(int,error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stats.Attempts++
	if g.revoked || g.epoch!=g.allow.Epoch {
		g.stats.DeniedEpoch++
		return 0,errors.New("observation authority no longer current")
	}
	if !time.Now().Before(g.allow.Deadline) {
		g.stats.DeniedExpiry++
		return 0,errors.New("observation expired")
	}
	var q krpc.Msg
	if addr==nil || addr.String()!=g.allow.Target || len(p)>4096 ||
		bencode.Unmarshal(p,&q)!=nil || q.Y!="q" || q.Q!="get_peers" ||
		!q.ReadOnly || q.A==nil || q.A.InfoHash!=krpc.ID(g.allow.Hash) {
		g.stats.DeniedPolicy++
		return 0,errors.New("datagram outside read-only observation scope")
	}
	if g.stats.ReservedPackets>=g.allow.MaxPackets || g.stats.ReservedBytes+len(p)>g.allow.MaxBytes {
		g.stats.DeniedBudget++
		return 0,errors.New("observation budget exhausted")
	}
	// Reserve before the system call, even if the kernel rejects the send.
	// Keep revoke/epoch change serialized with the actual admission boundary.
	g.stats.ReservedPackets++
	g.stats.ReservedBytes+=len(p)
	n,err:=g.PacketConn.WriteTo(p,addr)
	if err!=nil {g.stats.TransportErrors++;return n,err}
	g.stats.SentPackets++
	g.stats.SentBytes+=n
	return n,err
}
