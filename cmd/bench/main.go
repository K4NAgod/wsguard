// Command bench compares WireGuard over plain UDP, WebTransport (h3) and
// WebSocket (h2).
//
//	bench            emulated link: goodput and latency at several loss rates
//	bench -loopback  real loopback sockets: throughput, packet rate and latency limits
//
// Everything runs in one process on gVisor netstack; no privileges are needed.
package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/K4NAgod/wsguard/httpbind"
	"github.com/K4NAgod/wsguard/internal/netem"
	"github.com/K4NAgod/wsguard/internal/selfcert"
	"github.com/K4NAgod/wsguard/internal/wgtest"
	"golang.zx2c4.com/wireguard/conn"
)

var (
	loopback = flag.Bool("loopback", false, "measure CPU-bound limits on real loopback")
	mbps     = flag.Float64("mbps", 50, "emulated bottleneck rate")
	rtt      = flag.Duration("rtt", 40*time.Millisecond, "emulated round-trip time")
	seeds    = flag.Int("seeds", 3, "runs per case")
	parallel = flag.Int("parallel", 6, "emulated runs at once")
	duration = flag.Duration("t", 8*time.Second, "bulk transfer time")
	rack     = flag.Bool("rack", false, "use gVisor's RACK recovery on the emulated hosts")
	unsent   = flag.Int("unsent", 32<<10, "emulate the limit for unsent TCP data that Linux has, in bytes; 0 for none")
	probeLen = flag.Int("probe", 200, "bytes in the packets that measure latency under load, at least 12")
	streams  = flag.Int("streams", 1, "connections inside the tunnel in the bulk transfer")
	conns    = flag.Int("conns", 0, "short TCP connections to open per second during the bulk transfer")
	pool     = flag.Int("pool", 0, "WebSocket connections per client; 0 for the default")
	profile  = flag.String("cpuprofile", "", "write a CPU profile to this file")
	only     = flag.String("only", "", "with -loopback, run just the tests whose name contains this")
	mtu      = flag.Int("mtu", 1280, "MTU inside the tunnel")
	vias     = flag.String("via", "tcp,udp,h3,h2", "transports to compare")
	lossList = flag.String("loss", "0,0.1,1,3", "loss rates to emulate, in percent")
)

var (
	underServer = netip.MustParseAddr("192.0.2.1")
	underClient = netip.MustParseAddr("192.0.2.2")
)

func main() {
	flag.Parse()
	if *profile != "" {
		f, err := os.Create(*profile)
		if err != nil {
			log.Fatal(err)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			log.Fatal(err)
		}
		defer pprof.StopCPUProfile()
	}
	if *loopback {
		runLoopback()
		return
	}
	runEmulated()
}

// ---- emulated link ----

type result struct {
	goodput    float64 // Mbit/s
	idle, load []time.Duration
	idleSent   int
	loadSent   int
	short      []time.Duration // time taken by short connections
	shortSent  int
}

func runEmulated() {
	type key struct {
		transport string
		loss      float64
	}
	transports := strings.Split(*vias, ",")
	var losses []float64
	for _, s := range strings.Split(*lossList, ",") {
		pct, err := strconv.ParseFloat(s, 64)
		if err != nil {
			log.Fatal(err)
		}
		losses = append(losses, pct/100)
	}

	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		res = map[key][]result{}
		sem = make(chan struct{}, *parallel)
	)
	for seed := range *seeds {
		for _, loss := range losses {
			for _, tr := range transports {
				wg.Add(1)
				go func() {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					r, err := emulate(tr, loss, uint64(seed+1))
					if err != nil {
						log.Printf("%s loss=%v seed=%d: %v", tr, loss, seed, err)
						return
					}
					mu.Lock()
					res[key{tr, loss}] = append(res[key{tr, loss}], r)
					mu.Unlock()
				}()
			}
		}
	}
	wg.Wait()

	fmt.Printf("link: %v Mbit/s, RTT %v, buffer = 1 RTT, %d CPUs\n", *mbps, *rtt, runtime.NumCPU())
	fmt.Println("tcp = plain TCP on the link, no tunnel")
	fmt.Println("one-way latency (ms) of a 100 pkt/s UDP stream: p50/p99/max, (lost %)")
	head := "latency under load"
	if *conns > 0 {
		fmt.Printf("short connections: %d/s, each sends 500 bytes and waits for 4000; failed after 5 s\n", *conns)
		head = fmt.Sprintf("%-28s %s", head, "short connections")
	}
	fmt.Printf("%-6s %-7s %-24s %-28s %s\n", "loss", "via", "goodput Mbit/s (runs)", "latency idle", head)
	for _, loss := range losses {
		for _, tr := range transports {
			rs := res[key{tr, loss}]
			if len(rs) == 0 {
				continue
			}
			var g []float64
			var all result
			for _, r := range rs {
				g = append(g, r.goodput)
				all.idle = append(all.idle, r.idle...)
				all.load = append(all.load, r.load...)
				all.idleSent += r.idleSent
				all.loadSent += r.loadSent
				all.short = append(all.short, r.short...)
				all.shortSent += r.shortSent
			}
			slices.Sort(g)
			fmt.Printf("%-6s %-7s %-24s %-28s %-28s %s\n", fmt.Sprintf("%.1f%%", loss*100), tr,
				fmt.Sprintf("%5.1f  %.1f", g[len(g)/2], g),
				latency(all.idle, all.idleSent), latency(all.load, all.loadSent), latency(all.short, all.shortSent))
		}
	}
}

func latency(d []time.Duration, sent int) string {
	if len(d) == 0 {
		return "-"
	}
	slices.Sort(d)
	ms := func(q float64) float64 { return float64(d[int(q*float64(len(d)-1))].Microseconds()) / 1000 }
	return fmt.Sprintf("%.0f/%.0f/%.0f (%.1f%%)", ms(.5), ms(.99), ms(1), 100*(1-float64(len(d))/float64(sent)))
}

func emulate(transport string, loss float64, seed uint64) (result, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server, client, err := netem.NewPair(ctx, underServer, underClient, netem.Config{
		Mbps: *mbps, Delay: *rtt / 2, Loss: loss, Buffer: *rtt, Seed: seed, RACK: *rack, Unsent: *unsent,
	})
	if err != nil {
		return result{}, err
	}

	if transport == "tcp" {
		l, err := server.ListenTCP(5001)
		if err != nil {
			return result{}, err
		}
		g, err := bulk(client.DialContext, l, *duration)
		return result{goodput: g}, err
	}

	var sb, cb conn.Bind
	endpoint := netip.AddrPortFrom(underServer, 51820).String()
	if transport == "udp" {
		sb, cb = &udpBind{host: server}, &udpBind{host: client}
	} else {
		srvTLS, cliTLS, err := selfcert.ForTest(underServer.String())
		if err != nil {
			return result{}, err
		}
		l, err := server.ListenTCP(443)
		if err != nil {
			return result{}, err
		}
		pc, err := server.ListenUDP(443)
		if err != nil {
			return result{}, err
		}
		b := httpbind.New(httpbind.Options{})
		go httpbind.Serve(ctx, l, pc, srvTLS, b)
		sb, cb = b, httpbind.New(httpbind.Options{
			TLSConfig:   cliTLS,
			Connections: *pool,
			DialTCP:     client.DialContext,
			ListenUDP:   func(netip.Addr) (net.PacketConn, error) { return client.ListenUDP(0) },
		})
		endpoint = fmt.Sprintf("%s://%s/", transport, underServer)
	}
	p, err := wgtest.NewPair(sb, cb, endpoint, *mtu)
	if err != nil {
		return result{}, err
	}
	defer p.ClientDev.Down()
	defer p.ServerDev.Down()

	probe, err := newProbe(p)
	if err != nil {
		return result{}, err
	}
	probe.run(2 * time.Second) // bring the tunnel up; discard
	var r result
	r.idle, r.idleSent = probe.run(5 * time.Second)

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.load, r.loadSent = probe.run(*duration)
	}()
	shorts := make(chan struct{})
	go func() {
		defer close(shorts)
		if *conns > 0 {
			time.Sleep(time.Second)
			r.short, r.shortSent = shortConns(p, *conns, *duration-time.Second)
		}
	}()
	r.goodput, err = tunnelBulk(p)
	<-done
	<-shorts
	return r, err
}

func tunnelBulk(p *wgtest.Pair) (float64, error) {
	l, err := p.Server.ListenTCP(netip.AddrPortFrom(wgtest.ServerIP, 5001))
	if err != nil {
		return 0, err
	}
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		return p.Client.DialTCP(ctx, netip.MustParseAddrPort(addr))
	}
	return bulk(dial, l, *duration)
}

// bulk sends TCP streams to l for d and returns the receiver's total rate in
// Mbit/s, not counting the first second.
func bulk(dial func(context.Context, string, string) (net.Conn, error), l net.Listener, d time.Duration) (float64, error) {
	defer l.Close()
	var n atomic.Int64
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 256<<10)
				for {
					k, err := c.Read(buf)
					n.Add(int64(k))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for range *streams {
		c, err := dial(ctx, "tcp", l.Addr().String())
		if err != nil {
			return 0, err
		}
		defer c.Close()
		defer c.SetDeadline(time.Now())
		go func() {
			buf := make([]byte, 64<<10)
			for {
				if _, err := c.Write(buf); err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(time.Second)
	n0, t0 := n.Load(), time.Now()
	time.Sleep(d - time.Second)
	return float64(n.Load()-n0) * 8 / 1e6 / time.Since(t0).Seconds(), nil
}

// shortConns opens connections at a steady rate for d, and returns how long each
// took that succeeded, and how many there were.
func shortConns(p *wgtest.Pair, rate int, d time.Duration) (took []time.Duration, sent int) {
	const request, response, timeout = 500, 4000, 5 * time.Second
	addr := netip.AddrPortFrom(wgtest.ServerIP, 5003)
	l, err := p.Server.ListenTCP(addr)
	if err != nil {
		return nil, 0
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(timeout))
				if _, err := io.CopyN(io.Discard, c, request); err == nil {
					c.Write(make([]byte, response))
				}
			}()
		}
	}()
	one := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		deadline, _ := ctx.Deadline()
		c, err := p.Client.DialTCP(ctx, addr)
		if err != nil {
			return err
		}
		defer c.Close()
		c.SetDeadline(deadline)
		if _, err := c.Write(make([]byte, request)); err != nil {
			return err
		}
		_, err = io.CopyN(io.Discard, c, response)
		return err
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	t := time.NewTicker(time.Second / time.Duration(rate))
	defer t.Stop()
	for start := time.Now(); time.Since(start) < d; sent++ {
		<-t.C
		wg.Go(func() {
			begin := time.Now()
			if one() == nil {
				mu.Lock()
				defer mu.Unlock()
				took = append(took, time.Since(begin))
			}
		})
	}
	wg.Wait()
	return took, sent
}

// probe sends small timestamped datagrams through the tunnel. Sender and
// receiver share a clock, so it measures true one-way delay.
type probe struct {
	c     net.Conn
	epoch time.Time
	mu    sync.Mutex
	round uint32
	got   []time.Duration
}

func newProbe(p *wgtest.Pair) (*probe, error) {
	addr := netip.AddrPortFrom(wgtest.ServerIP, 5002)
	s, err := p.Server.ListenUDP(addr)
	if err != nil {
		return nil, err
	}
	c, err := p.Client.DialUDP(addr)
	if err != nil {
		return nil, err
	}
	pr := &probe{c: c, epoch: time.Now()}
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, err := io.ReadAtLeast(s, buf, 12); err != nil {
				return
			}
			now := time.Since(pr.epoch)
			pr.mu.Lock()
			if binary.BigEndian.Uint32(buf) == pr.round {
				pr.got = append(pr.got, now-time.Duration(binary.BigEndian.Uint64(buf[4:])))
			}
			pr.mu.Unlock()
		}
	}()
	return pr, nil
}

func (p *probe) run(d time.Duration) ([]time.Duration, int) {
	p.mu.Lock()
	p.round++
	p.got = nil
	msg := make([]byte, *probeLen)
	binary.BigEndian.PutUint32(msg, p.round)
	p.mu.Unlock()

	sent := 0
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for start := time.Now(); time.Since(start) < d; sent++ {
		<-t.C
		binary.BigEndian.PutUint64(msg[4:], uint64(time.Since(p.epoch)))
		p.c.Write(msg)
	}
	time.Sleep(time.Second) // stragglers
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.got, sent
}

// udpBind is a minimal conn.Bind for UDP on an emulated host.
type udpBind struct {
	host *netem.Host
	mu   sync.Mutex
	c    net.PacketConn
}

func (b *udpBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	c, err := b.host.ListenUDP(51820)
	if err != nil {
		return nil, 0, err
	}
	b.mu.Lock()
	b.c = c
	b.mu.Unlock()
	return []conn.ReceiveFunc{func(p [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := c.ReadFrom(p[0])
		if err != nil {
			return 0, net.ErrClosed
		}
		sizes[0], eps[0] = n, &conn.StdNetEndpoint{AddrPort: from.(*net.UDPAddr).AddrPort()}
		return 1, nil
	}}, 51820, nil
}

func (b *udpBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c != nil {
		b.c.Close()
		b.c = nil
	}
	return nil
}

func (b *udpBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	c := b.c
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	to := net.UDPAddrFromAddrPort(ep.(*conn.StdNetEndpoint).AddrPort)
	for _, p := range bufs {
		if _, err := c.WriteTo(p, to); err != nil {
			return err
		}
	}
	return nil
}

func (b *udpBind) SetMark(uint32) error { return nil }
func (b *udpBind) BatchSize() int       { return 1 }
func (b *udpBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	return &conn.StdNetEndpoint{AddrPort: ap}, err
}
