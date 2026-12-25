package flow_test

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/internal/flow"
	"github.com/K4NAgod/wsguard/internal/wgtest"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/tun"
)

// recorder counts the sent data messages of each flow.
type recorder struct {
	conn.Bind
	mu    sync.Mutex
	flows map[uint32]int
}

func (r *recorder) Send(bufs [][]byte, ep conn.Endpoint) error {
	r.mu.Lock()
	for _, p := range bufs {
		if p[0] == 4 && len(p) > 32 {
			r.flows[flow.Of(p)]++
		}
	}
	r.mu.Unlock()
	return r.Bind.Send(bufs, ep)
}

// Marks must survive encryption by wireguard-go, which this package relies on.
func TestThroughWireGuard(t *testing.T) {
	binds := bindtest.NewChannelBinds()
	r := &recorder{Bind: binds[1], flows: map[uint32]int{}}
	p, err := wgtest.NewPair(binds[0], r, "127.0.0.1:2", 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	at := netip.AddrPortFrom(wgtest.ServerIP, 7)
	l, err := p.Server.ListenTCP(at)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	const conns, size = 5, 100 << 10
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for range conns {
		c, err := p.Client.DialTCP(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		go c.Write(make([]byte, size))
		if _, err := io.CopyN(io.Discard, c, size); err != nil {
			t.Fatal(err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.flows[0] > 0 || len(r.flows) != conns {
		t.Errorf("messages by flow: %v, want %d flows and none unknown", r.flows, conns)
	}
}

type packets struct {
	tun.Device
	list [][]byte
}

func (d packets) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for i, p := range d.list {
		sizes[i] = copy(bufs[i][offset:], p)
	}
	return len(d.list), nil
}

func TestHash(t *testing.T) {
	ip4 := func(proto byte, src, dst string, ports ...byte) []byte {
		p := make([]byte, 60)
		p[0], p[9] = 0x45, proto
		copy(p[12:], net.ParseIP(src).To4())
		copy(p[16:], net.ParseIP(dst).To4())
		copy(p[20:], ports)
		return p
	}
	ip6 := func(proto byte, src, dst string, ports ...byte) []byte {
		p := make([]byte, 60)
		p[0], p[6] = 0x60, proto
		copy(p[8:], net.ParseIP(src))
		copy(p[24:], net.ParseIP(dst))
		copy(p[40:], ports)
		return p
	}
	const a, b, a6, b6 = "10.0.0.1", "10.0.0.2", "fd00::1", "fd00::2"
	longer := append(ip4(6, a, b, 1, 2, 3, 4), 9, 9, 9)
	first, second := ip4(17, a, b, 1, 2, 3, 4), ip4(17, a, b, 7, 7, 7, 7)
	first[6], second[7] = 0x20, 100 // fragments of one packet
	list := [][]byte{
		ip4(6, a, b, 1, 2, 3, 4), longer, // the same
		first, second, // the same
		ip4(6, a, b, 1, 2, 3, 5), ip4(17, a, b, 1, 2, 3, 4), ip4(6, b, a, 1, 2, 3, 4),
		ip6(6, a6, b6, 1, 2, 3, 4), ip6(6, a6, b6, 1, 2, 3, 5),
		ip4(1, a, b, 8, 0, 1, 1), ip4(1, a, b, 8, 0, 2, 2), // pings, the same
		{0x45, 0}, // not a packet
	}
	bufs, sizes := make([][]byte, len(list)), make([]int, len(list))
	for i := range bufs {
		bufs[i] = make([]byte, 200)
	}
	if _, err := flow.Mark(packets{list: list}).Read(bufs, sizes, 16); err != nil {
		t.Fatal(err)
	}
	h := make([]uint32, len(list))
	seen := map[uint32]bool{}
	for i := range bufs {
		h[i] = flow.Of(bufs[i][:16+sizes[i]+16])
		seen[h[i]] = true
	}
	if h[0] != h[1] || h[2] != h[3] || h[9] != h[10] || h[11] != 0 || len(seen) != 9 {
		t.Errorf("hashes: %x", h)
	}
	if h := flow.Of(make([]byte, 100)); h != 0 {
		t.Errorf("unmarked message has hash %x", h)
	}
}
