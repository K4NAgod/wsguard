package main

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/K4NAgod/wsguard/httpbind"
	"github.com/K4NAgod/wsguard/internal/flow"
	"github.com/K4NAgod/wsguard/internal/selfcert"
	"github.com/K4NAgod/wsguard/internal/wgtest"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const wgOverhead = 32 // WireGuard transport header and tag

// inFlight is the window per client. It is within the Bind's send queue, so that
// the sender does not overrun it; from 32 to 2048 it makes little difference.
const inFlight = 256

func runLoopback() {
	vs := strings.Split(*vias, ",")
	if *vias == "tcp,udp,h3,h2" { // the emulation's default
		vs = []string{"udp", "h3", "h2", "wss"}
	}
	type test struct {
		name string
		run  func(via string) (sample, error)
	}
	tests := []test{
		{"transport only, full packets", func(via string) (sample, error) {
			return transportRun(via, *mtu+wgOverhead, *duration)
		}},
		{"transport only, 64-byte packets", func(via string) (sample, error) {
			return transportRun(via, 64+wgOverhead, *duration)
		}},
		{"tunnel, 64-byte packets, 1 client", func(via string) (sample, error) {
			return tunnelRun(via, 1, 64, *duration)
		}},
	}
	for _, n := range []int{1, 4, 16} {
		tests = append(tests, test{fmt.Sprintf("tunnel, full packets, %d client(s)", n), func(via string) (sample, error) {
			return tunnelRun(via, n, *mtu, *duration)
		}})
	}

	tests = slices.DeleteFunc(tests, func(t test) bool { return !strings.Contains(t.name, *only) })

	// The machine's speed drifts with temperature and power limits. Going round
	// all transports in turn spreads that over them evenly.
	samples := map[string][]sample{}
	rtts := map[string][]time.Duration{}
	for round := range *seeds {
		for _, t := range tests {
			for i := range vs {
				via := vs[(i+round)%len(vs)]
				s, err := t.run(via)
				if err != nil {
					log.Fatalf("%s, %s: %v", via, t.name, err)
				}
				samples[t.name+via] = append(samples[t.name+via], s)
			}
		}
		for _, via := range vs {
			r, err := pingPong(via, 2000)
			if err != nil {
				log.Fatalf("%s: %v", via, err)
			}
			rtts[via] = append(rtts[via], r...)
		}
	}

	fmt.Printf("loopback, both ends in one process, %d CPUs; median of %d interleaved runs of %v\n",
		runtime.NumCPU(), *seeds, *duration)
	for _, t := range tests {
		fmt.Printf("\n%s\n%-4s %9s %8s %6s %6s  %s\n", t.name, "", "Mbit/s", "kpkt/s", "cores", "lost", "runs Mbit/s")
		for _, via := range vs {
			all := samples[t.name+via]
			slices.SortFunc(all, func(a, b sample) int { return cmp.Compare(a.mbps(), b.mbps()) })
			m := all[len(all)/2]
			var rates []string
			for _, s := range all {
				rates = append(rates, fmt.Sprintf("%.0f", s.mbps()))
			}
			lost := 100 * (1 - float64(m.packets)/float64(max(m.sent, 1)))
			fmt.Printf("%-4s %9.0f %8.0f %6.1f %5.1f%%  %s\n", via, m.mbps(), float64(m.packets)/1e3/m.elapsed.Seconds(),
				m.cpu.Seconds()/m.elapsed.Seconds(), max(lost, 0), strings.Join(rates, " "))
		}
	}
	fmt.Println("\ntransport round trip of 96 bytes, unloaded (µs)")
	for _, via := range vs {
		r := rtts[via]
		slices.Sort(r)
		us := func(q float64) int64 { return r[int(q*float64(len(r)-1))].Microseconds() }
		fmt.Printf("%-4s p50 %d, p99 %d\n", via, us(.5), us(.99))
	}
}

// sample is what one run received.
type sample struct {
	bytes, packets, sent int64
	elapsed, cpu         time.Duration
}

func (s sample) mbps() float64 { return float64(s.bytes) * 8 / 1e6 / s.elapsed.Seconds() }

// window limits the packets in flight, without spinning. Packets that do not
// arrive for a while are written off as lost.
type window struct {
	size      int64
	sent, got atomic.Int64
	forgiven  int64 // sender only
	arrived   chan struct{}
}

func newWindow(size int) *window { return &window{size: int64(size), arrived: make(chan struct{}, 1)} }

// acquire blocks until at least one packet may be sent and returns how many, at
// most limit, or 0 if done is closed.
func (w *window) acquire(limit int, done <-chan struct{}) int {
	for {
		if n := w.size - (w.sent.Load() - w.got.Load() - w.forgiven); n > 0 {
			n = min(n, int64(limit))
			w.sent.Add(n)
			return int(n)
		}
		before := w.got.Load()
		t := time.NewTimer(20 * time.Millisecond)
		select {
		case <-w.arrived:
		case <-done:
			t.Stop()
			return 0
		case <-t.C:
			if w.got.Load() == before {
				w.forgiven = w.sent.Load() - before
			}
		}
		t.Stop()
	}
}

func (w *window) arrive(n int) {
	w.got.Add(int64(n))
	select {
	case w.arrived <- struct{}{}:
	default:
	}
}

// measure lets traffic settle and then samples all windows for d.
func measure(ws []*window, size int, d time.Duration) (sample, error) {
	total := func() (got, sent int64) {
		for _, w := range ws {
			got += w.got.Load()
			sent += w.sent.Load()
		}
		return
	}
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		up := 0
		for _, w := range ws {
			if w.got.Load() > w.size {
				up++
			}
		}
		if up == len(ws) {
			break
		}
		if time.Since(start) > 10*time.Second {
			return sample{}, errors.New("no traffic after 10 s")
		}
	}
	time.Sleep(200 * time.Millisecond)
	g0, s0 := total()
	c0, t0 := cpuTime(), time.Now()
	time.Sleep(d)
	g1, s1 := total()
	s := sample{packets: g1 - g0, sent: s1 - s0, elapsed: time.Since(t0), cpu: cpuTime() - c0}
	s.bytes = s.packets * int64(size)
	return s, nil
}

// serveLoopback returns a server Bind on real sockets, a constructor for clients,
// and the address to dial once the server Bind is open on the given port.
func serveLoopback(ctx context.Context, via string) (server conn.Bind, client func() conn.Bind, target func(port uint16) string, err error) {
	if via == "udp" {
		return conn.NewDefaultBind(), conn.NewDefaultBind, func(port uint16) string { return fmt.Sprintf("127.0.0.1:%d", port) }, nil
	}
	srvTLS, cliTLS, err := selfcert.ForTest("127.0.0.1")
	if err != nil {
		return nil, nil, nil, err
	}
	var l net.Listener
	var pc net.PacketConn
	for range 20 { // the port must be free for both TCP and UDP
		if l, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			return nil, nil, nil, err
		}
		if pc, err = net.ListenPacket("udp", l.Addr().String()); err == nil {
			break
		}
		l.Close()
	}
	if err != nil {
		return nil, nil, nil, err
	}
	b := httpbind.New(httpbind.Options{})
	go func() {
		httpbind.Serve(ctx, l, pc, srvTLS, b)
		pc.Close()
	}()
	return b, func() conn.Bind { return httpbind.New(httpbind.Options{TLSConfig: cliTLS, Connections: *pool}) },
		func(uint16) string { return fmt.Sprintf("%s://%s/", via, l.Addr()) }, nil
}

// openPair opens both Binds without WireGuard above them.
func openPair(ctx context.Context, via string) (sb, cb conn.Bind, srecv, crecv []conn.ReceiveFunc, ep conn.Endpoint, err error) {
	sb, client, target, err := serveLoopback(ctx, via)
	if err != nil {
		return
	}
	var port uint16
	if srecv, port, err = sb.Open(0); err != nil {
		return
	}
	cb = client()
	if crecv, _, err = cb.Open(0); err != nil {
		return
	}
	ep, err = cb.ParseEndpoint(target(port))
	return
}

// receive calls f with every batch until the Bind closes.
func receive(b conn.Bind, fns []conn.ReceiveFunc, f func(bufs [][]byte, sizes []int, eps []conn.Endpoint)) {
	for _, fn := range fns {
		go func() {
			n := b.BatchSize()
			bufs, sizes, eps := make([][]byte, n), make([]int, n), make([]conn.Endpoint, n)
			for i := range bufs {
				bufs[i] = make([]byte, 65535)
			}
			for {
				k, err := fn(bufs, sizes, eps)
				if errors.Is(err, net.ErrClosed) {
					return
				}
				if err == nil {
					f(bufs[:k], sizes[:k], eps[:k])
				}
			}
		}()
	}
}

func transportRun(via string, size int, d time.Duration) (sample, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sb, cb, srecv, _, ep, err := openPair(ctx, via)
	if err != nil {
		return sample{}, err
	}
	defer sb.Close()
	defer cb.Close()
	w := newWindow(inFlight)
	receive(sb, srecv, func(b [][]byte, _ []int, _ []conn.Endpoint) { w.arrive(len(b)) })
	go func() {
		batch := make([][]byte, min(cb.BatchSize(), 128))
		for i := range batch {
			batch[i] = make([]byte, size)
		}
		for {
			n := w.acquire(len(batch), ctx.Done())
			if n == 0 || errors.Is(cb.Send(batch[:n], ep), net.ErrClosed) {
				return
			}
		}
	}()
	return measure([]*window{w}, size, d)
}

func pingPong(via string, count int) ([]time.Duration, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sb, cb, srecv, crecv, ep, err := openPair(ctx, via)
	if err != nil {
		return nil, err
	}
	defer sb.Close()
	defer cb.Close()
	receive(sb, srecv, func(b [][]byte, sizes []int, eps []conn.Endpoint) {
		for i := range b {
			sb.Send([][]byte{b[i][:sizes[i]]}, eps[i])
		}
	})
	back := make(chan uint64, 16)
	receive(cb, crecv, func(b [][]byte, _ []int, _ []conn.Endpoint) {
		for i := range b {
			back <- binary.BigEndian.Uint64(b[i])
		}
	})
	const warmup = 200
	var out []time.Duration
	msg := make([]byte, 96)
	for i := range count + warmup {
		binary.BigEndian.PutUint64(msg, uint64(i))
		t0 := preciseTime()
		if err := cb.Send([][]byte{msg}, ep); err != nil {
			return nil, err
		}
		timeout := time.After(5 * time.Second)
		for got := false; !got; {
			select {
			case id := <-back:
				got = id == uint64(i)
			case <-timeout:
				return nil, errors.New("echo lost")
			}
		}
		if i >= warmup {
			out = append(out, preciseTime()-t0)
		}
	}
	slices.Sort(out)
	return out, nil
}

// tunnelRun sends from n WireGuard clients to one server, encryption included.
// The TUN devices are in memory, so the operating system's TUN driver and TCP/IP
// stack are not part of the result.
func tunnelRun(via string, n, size int, d time.Duration) (sample, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sb, client, target, err := serveLoopback(ctx, via)
	if err != nil {
		return sample{}, err
	}
	sk, spub, err := wgtest.NewKey()
	if err != nil {
		return sample{}, err
	}
	port := uint16(0)
	if via == "udp" { // wireguard-go does not tell which port it was given
		pc, err := net.ListenPacket("udp", ":0")
		if err != nil {
			return sample{}, err
		}
		port = uint16(pc.LocalAddr().(*net.UDPAddr).Port)
		pc.Close()
	}

	windows := make([]*window, n)
	serverCfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", sk, port)
	clientCfgs := make([]string, n)
	for i := range n {
		windows[i] = newWindow(inFlight)
		ck, cpub, err := wgtest.NewKey()
		if err != nil {
			return sample{}, err
		}
		serverCfg += fmt.Sprintf("public_key=%s\nallowed_ip=%s/32\n", cpub, clientAddr(i))
		clientCfgs[i] = fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=%s/32\nendpoint=%s\n",
			ck, spub, wgtest.ServerIP, target(port))
	}
	server, err := upFlood(sb, serverCfg, &floodTUN{windows: windows})
	if err != nil {
		return sample{}, err
	}
	defer server.Close()
	for i := range n {
		dev, err := upFlood(client(), clientCfgs[i], &floodTUN{send: windows[i], packet: ipv4UDP(clientAddr(i), wgtest.ServerIP, size)})
		if err != nil {
			return sample{}, err
		}
		defer dev.Close()
	}
	return measure(windows, size, d)
}

func clientAddr(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, 77, 1, byte(i)}) }

func upFlood(b conn.Bind, cfg string, t *floodTUN) (*device.Device, error) {
	t.done, t.events = make(chan struct{}), make(chan tun.Event, 1)
	t.events <- tun.EventUp
	dev := device.NewDevice(flow.Mark(t), b, device.NewLogger(device.LogLevelSilent, ""))
	if err := errors.Join(dev.IpcSet(cfg), dev.Up()); err != nil {
		dev.Close()
		return nil, err
	}
	return dev, nil
}

func ipv4UDP(src, dst netip.Addr, size int) []byte {
	p := make([]byte, size)
	p[0], p[8], p[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[2:], uint16(size))
	copy(p[12:], src.AsSlice())
	copy(p[16:], dst.AsSlice())
	binary.BigEndian.PutUint16(p[24:], uint16(size-20))
	return p
}

// floodTUN is a TUN device that produces copies of packet as fast as send allows,
// and counts what it is given in the window of the client that sent it.
type floodTUN struct {
	send    *window
	packet  []byte
	stream  int
	windows []*window
	events  chan tun.Event
	done    chan struct{}
	closed  atomic.Bool
}

func (t *floodTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if t.send == nil {
		<-t.done
		return 0, os.ErrClosed
	}
	n := t.send.acquire(len(bufs), t.done)
	if n == 0 {
		return 0, os.ErrClosed
	}
	for i := range n {
		sizes[i] = copy(bufs[i][offset:], t.packet)
		t.stream = (t.stream + 1) % *streams
		binary.BigEndian.PutUint16(bufs[i][offset+20:], uint16(t.stream)) // source port
	}
	return n, nil
}

func (t *floodTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if i := int(b[offset+15]); i < len(t.windows) {
			t.windows[i].arrive(1)
		}
	}
	return len(bufs), nil
}

func (t *floodTUN) Close() error {
	if !t.closed.Swap(true) {
		close(t.done)
		close(t.events)
	}
	return nil
}

func (t *floodTUN) File() *os.File           { return nil }
func (t *floodTUN) MTU() (int, error)        { return *mtu, nil }
func (t *floodTUN) Name() (string, error)    { return "flood", nil }
func (t *floodTUN) Events() <-chan tun.Event { return t.events }
func (t *floodTUN) BatchSize() int           { return conn.IdealBatchSize }
