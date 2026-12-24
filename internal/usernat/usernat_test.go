package usernat

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/internal/wgtest"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

var (
	peer4, peer6     = netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("fd00:9::2")
	server4          = netip.MustParseAddr("10.9.0.1")
	remote4, remote6 = netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8::7")
)

// fake is the real device: it records what is written and has nothing to read
// except what goes into in.
type fake struct {
	tun.Device
	in     chan []byte
	out    chan []byte
	closed chan struct{}
}

func (f *fake) MTU() (int, error) { return 1280, nil }
func (f *fake) BatchSize() int    { return 1 }
func (f *fake) Close() error      { close(f.closed); return nil }
func (f *fake) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-f.in:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-f.closed:
		return 0, os.ErrClosed
	}
}
func (f *fake) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		f.out <- bytes.Clone(b[offset:])
	}
	return len(bufs), nil
}

// redirect sends datagrams for the test addresses to this machine, and makes the
// answers seem to come from there.
type redirect struct {
	net.PacketConn
	remote netip.Addr
}

func (r redirect) WriteTo(b []byte, to net.Addr) (int, error) {
	return r.PacketConn.WriteTo(b, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: to.(*net.UDPAddr).Port})
}

func (r redirect) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := r.PacketConn.ReadFrom(b)
	if err != nil {
		return n, from, err
	}
	return n, net.UDPAddrFromAddrPort(netip.AddrPortFrom(r.remote, from.(*net.UDPAddr).AddrPort().Port())), nil
}

type setup struct {
	nat    *nat
	dev    *fake
	hosts  map[netip.Addr]*wgtest.Net
	toPeer chan []byte // packets for addresses without a host
}

// connect joins hosts with the peers' addresses to a NAT, instead of WireGuard.
// lose is asked for every packet.
func connect(t *testing.T, opts Options, lose func() bool, change func(*nat)) *setup {
	t.Helper()
	s := &setup{dev: &fake{in: make(chan []byte), out: make(chan []byte, 100), closed: make(chan struct{})},
		hosts: map[netip.Addr]*wgtest.Net{}, toPeer: make(chan []byte, 100)}
	opts.Tunnel = []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24"), netip.MustParsePrefix("fd00:9::1/64")}
	n, err := start(s.dev, opts, func(n *nat) {
		n.dial = func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
			if to.Addr() != remote4 && to.Addr() != remote6 {
				return nil, errors.New("unexpected address " + to.String())
			}
			return new(net.Dialer).DialContext(ctx, "tcp", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), to.Port()).String())
		}
		n.listen = func(network string) (net.PacketConn, error) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if network == "udp6" {
				return redirect{pc, remote6}, err
			}
			return redirect{pc, remote4}, err
		}
		if change != nil {
			change(n)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	s.nat = n
	if lose == nil {
		lose = func() bool { return false }
	}
	devs := map[netip.Addr]tun.Device{}
	var wg sync.WaitGroup
	for _, a := range []netip.Addr{peer4, peer6} {
		d, host, err := wgtest.NewTUN(a, 1280)
		if err != nil {
			t.Fatal(err)
		}
		devs[a], s.hosts[a] = d, host
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, size := [][]byte{make([]byte, 65535)}, []int{0}
			for {
				if _, err := d.Read(b, size, 8); err != nil {
					return
				}
				if !lose() {
					n.Write([][]byte{b[0][:8+size[0]]}, 8)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		b, sizes := make([][]byte, 64), make([]int, 64)
		for i := range b {
			b[i] = make([]byte, 65535)
		}
		for {
			num, err := n.Read(b, sizes, 8)
			if err != nil {
				return
			}
			for i := range num {
				p := b[i][8 : 8+sizes[i]]
				dst, _ := destination(p)
				if d := devs[dst]; d == nil || protocol(p) == icmp4 || protocol(p) == icmp6 {
					select {
					case s.toPeer <- bytes.Clone(p):
					default:
					}
				} else if !lose() {
					d.Write([][]byte{b[i][:8+sizes[i]]}, 8)
				}
			}
		}
	}()
	t.Cleanup(func() {
		n.Close()
		for _, d := range devs {
			d.Close()
		}
		wg.Wait()
	})
	return s
}

func listen(t *testing.T, serve func(*net.TCPConn)) uint16 {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); serve(c.(*net.TCPConn)) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).AddrPort().Port()
}

func each(t *testing.T, f func(t *testing.T, peer, remote netip.Addr)) {
	t.Run("IPv4", func(t *testing.T) { f(t, peer4, remote4) })
	t.Run("IPv6", func(t *testing.T) { f(t, peer6, remote6) })
}

// The server answers only after the end of the request, so half-closed
// connections must work, and nothing may be lost.
func TestTCP(t *testing.T) {
	s := connect(t, Options{}, nil, nil)
	port := listen(t, func(c *net.TCPConn) {
		b, _ := io.ReadAll(c)
		c.Write(b)
	})
	each(t, func(t *testing.T, peer, remote netip.Addr) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		c, err := s.hosts[peer].DialTCP(ctx, netip.AddrPortFrom(remote, port))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(20 * time.Second))
		data := make([]byte, 3<<20)
		rand.Read(data)
		go func() {
			c.Write(data)
			c.(interface{ CloseWrite() error }).CloseWrite()
		}()
		if got, err := io.ReadAll(c); !bytes.Equal(got, data) {
			t.Errorf("got %d bytes, %v", len(got), err)
		}
	})
}

func TestTCPRefused(t *testing.T) {
	s := connect(t, Options{}, nil, nil)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).AddrPort().Port()
	l.Close()
	each(t, func(t *testing.T, peer, remote netip.Addr) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := s.hosts[peer].DialTCP(ctx, netip.AddrPortFrom(remote, port)); err == nil || ctx.Err() != nil {
			t.Errorf("got %v, want a refusal", err)
		}
	})
}

// Either side's reset must reach the other, and closing the device ends all.
func TestTCPEnds(t *testing.T) {
	s := connect(t, Options{}, nil, nil)
	accepted := make(chan *net.TCPConn, 3)
	ended := make(chan error, 3)
	port := listen(t, func(c *net.TCPConn) {
		accepted <- c
		_, err := io.Copy(io.Discard, c)
		ended <- err
	})
	dial := func() net.Conn {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, err := s.hosts[peer4].DialTCP(ctx, netip.AddrPortFrom(remote4, port))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	wait := func(what string) {
		t.Helper()
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			t.Error("connection still open after", what)
		}
	}
	c := dial()
	(<-accepted).SetLinger(0)
	c.Close()
	wait("the peer closed it")

	c = dial()
	r := <-accepted
	r.SetLinger(0)
	r.Close()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("after a reset by the server: %v", err)
	}
	wait("the server reset it")

	dial()
	<-accepted
	s.nat.cancel()
	wait("the NAT was stopped")
}

func TestUDP(t *testing.T) {
	s := connect(t, Options{}, nil, func(n *nat) { n.idle = func(uint16) time.Duration { return 700 * time.Millisecond } })
	// Two servers that answer with the port the request came from.
	var ports []uint16
	for range 2 {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		ports = append(ports, pc.LocalAddr().(*net.UDPAddr).AddrPort().Port())
		go func() {
			b := make([]byte, 65535)
			for {
				n, from, err := pc.ReadFrom(b)
				if errors.Is(err, net.ErrClosed) {
					return
				}
				if err == nil {
					pc.WriteTo(append([]byte(from.String()+" "), b[:n]...), from)
				}
			}
		}()
	}
	each(t, func(t *testing.T, peer, remote netip.Addr) {
		// 5000 bytes need fragments in both directions.
		c, err := s.hosts[peer].ListenUDP(netip.AddrPortFrom(peer, 4000))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		seen := map[string]bool{}
		data := bytes.Repeat([]byte("0123456789"), 500)
		for _, size := range []int{0, 1, 5000} {
			for _, port := range ports {
				to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(remote, port))
				if _, err := c.WriteTo(data[:size], to); err != nil {
					t.Fatal(err)
				}
				c.SetReadDeadline(time.Now().Add(5 * time.Second))
				b := make([]byte, 65535)
				n, from, err := c.ReadFrom(b)
				if err != nil {
					t.Fatalf("%d bytes: %v", size, err)
				}
				mapped, got, _ := bytes.Cut(b[:n], []byte(" "))
				if from.String() != to.String() || !bytes.Equal(got, data[:size]) {
					t.Errorf("got %d bytes from %s, want %d from %s", len(got), from, size, to)
				}
				seen[string(mapped)] = true
			}
		}
		if len(seen) != 1 {
			t.Errorf("servers saw different ports: %v", seen)
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.nat.mu.Lock()
		n := len(s.nat.flows)
		s.nat.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d idle flows left", n)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// echo returns an echo request for dst.
func echo(src, dst netip.Addr, data string) []byte {
	msg := append([]byte{8, 0, 0, 0, 1, 2, 3, 4}, data...)
	if dst.Is4() {
		checksum.Put(msg[2:], ^checksum.Checksum(msg, 0))
		h := header.IPv4(make([]byte, 20))
		h.Encode(&header.IPv4Fields{TotalLength: uint16(20 + len(msg)), TTL: 9, Protocol: icmp4, SrcAddr: src, DstAddr: dst})
		h.SetChecksum(^h.CalculateChecksum())
		return append(h, msg...)
	}
	msg[0] = 128
	checksum.Put(msg[2:], ^checksum.Checksum(msg, header.PseudoHeaderChecksum(icmp6, src, dst, uint16(len(msg)))))
	h := header.IPv6(make([]byte, 40))
	h.Encode(&header.IPv6Fields{PayloadLength: uint16(len(msg)), TransportProtocol: icmp6, HopLimit: 9, SrcAddr: src, DstAddr: dst})
	return append(h, msg...)
}

func TestPing(t *testing.T) {
	s := connect(t, Options{Ping: func(dst netip.Addr, data []byte) bool {
		return (dst == remote4 || dst == remote6) && string(data) == "hello"
	}}, nil, nil)
	each(t, func(t *testing.T, peer, remote netip.Addr) {
		// No answer to the first: the NAT must not answer for others.
		s.nat.Write([][]byte{echo(peer, remote.Next(), "hello")}, 0)
		s.nat.Write([][]byte{echo(peer, remote, "hello")}, 0)
		var p []byte
		for {
			select {
			case p = <-s.toPeer:
			case <-time.After(5 * time.Second):
				t.Fatal("no reply")
			}
			if dst, _ := destination(p); dst == peer { // not the stack's own multicasts
				break
			}
		}
		if peer.Is4() {
			if h := header.IPv4(p); h.SourceAddress() != remote || !h.IsChecksumValid() || checksum.Checksum(h.Payload(), 0) != 0xffff || string(h.Payload()[4:]) != "\x01\x02\x03\x04hello" || h.Payload()[0] != 0 {
				t.Errorf("%x", p)
			}
		} else if h := header.IPv6(p); h.SourceAddress() != remote || checksum.Checksum(h.Payload(), header.PseudoHeaderChecksum(icmp6, remote, peer, 13)) != 0xffff || string(h.Payload()[4:]) != "\x01\x02\x03\x04hello" || h.Payload()[0] != 129 {
			t.Errorf("%x", p)
		}
	})
}

// What must not go through sockets of this machine.
func TestDevice(t *testing.T) {
	s := connect(t, Options{Ping: func(a netip.Addr, _ []byte) bool { t.Errorf("sent a ping to %s", a); return false }}, nil, nil)
	inside := []string{"10.9.0.1", "10.9.0.77", "fd00:9::1", "127.0.0.1", "::1", "0.0.0.0", "::", "255.255.255.255", "224.0.0.251", "169.254.169.254", "fe80::1", "ff02::1", "::ffff:127.0.0.1"}
	own := 0
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		inside = append(inside, netip.MustParsePrefix(a.String()).Addr().String())
		own++
	}
	if own == 0 {
		t.Error("this machine has no address")
	}
	for _, a := range inside {
		dst, src := netip.MustParseAddr(a), peer4
		if dst.Is6() {
			src = peer6
		}
		p := echo(src, dst, "x")
		s.nat.Write([][]byte{p}, 0)
		select {
		case got := <-s.dev.out:
			if !bytes.Equal(got, p) {
				t.Errorf("%s: packet changed", a)
			}
		case <-time.After(time.Second):
			t.Errorf("%s did not go to the device", a)
		}
	}
	// And the other way.
	p := echo(server4, netip.MustParseAddr("10.9.0.3"), "y")
	s.dev.in <- p
	if got := <-s.toPeer; !bytes.Equal(got, p) {
		t.Errorf("got %x", got)
	}
	for _, p := range [][]byte{{}, {0x45}, {0x60, 1}, make([]byte, 40), echo(peer4, remote4, "")[:21]} {
		s.nat.Write([][]byte{append([]byte{0}, p...)}, 1) // must not panic
	}
}

// The same through real WireGuard devices, for their buffers and concurrency.
func TestWireGuard(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wgPort := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	sk, spub, _ := wgtest.NewKey()
	ck, cpub, _ := wgtest.NewKey()
	up := func(d tun.Device, cfg string) {
		dev := device.NewDevice(d, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		t.Cleanup(dev.Close)
		if err := errors.Join(dev.IpcSet(cfg), dev.Up()); err != nil {
			t.Fatal(err)
		}
	}
	d, server, err := wgtest.NewTUN(server4, 1280)
	if err != nil {
		t.Fatal(err)
	}
	n, err := start(d, Options{Tunnel: []netip.Prefix{netip.PrefixFrom(server4, 24)}}, func(n *nat) {
		n.dial = func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), to.Port()).String())
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	up(n, fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\n", sk, wgPort, cpub, peer4))
	d, client, err := wgtest.NewTUN(peer4, 1280)
	if err != nil {
		t.Fatal(err)
	}
	up(d, fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=0.0.0.0/0\nendpoint=127.0.0.1:%d\n", ck, spub, wgPort))

	const size = 8 << 20
	serve := func(c net.Conn) {
		io.CopyN(c, zeros{}, size)
		c.Close()
	}
	port := listen(t, func(c *net.TCPConn) { serve(c) })
	inside, err := server.ListenTCP(netip.AddrPortFrom(server4, 7))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		if c, err := inside.Accept(); err == nil {
			serve(c)
		}
	}()
	// One to the internet and one to the server itself, at the same time.
	var wg sync.WaitGroup
	for _, to := range []netip.AddrPort{netip.AddrPortFrom(remote4, port), netip.AddrPortFrom(server4, 7)} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			c, err := client.DialTCP(ctx, to)
			if err != nil {
				t.Error(to, err)
				return
			}
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(20 * time.Second))
			if n, err := io.Copy(io.Discard, c); n != size || err != nil {
				t.Errorf("%s: got %d bytes, %v", to, n, err)
			}
		}()
	}
	wg.Wait()
}

// Many transfers in both directions with losses; none may stall.
func TestStress(t *testing.T) {
	for _, loss := range []int{0, 100, 30} { // one in so many packets
		t.Run(fmt.Sprint(loss), func(t *testing.T) { t.Parallel(); stress(t, loss) })
	}
}

func stress(t *testing.T, loss int) {
	var mu sync.Mutex
	count := uint32(1)
	s := connect(t, Options{}, func() bool {
		if loss == 0 {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		count ^= count << 13
		count ^= count >> 17
		count ^= count << 5
		return count%uint32(loss) == 0
	}, nil)
	const size = 4 << 20
	port := listen(t, func(c *net.TCPConn) {
		sent := make(chan struct{})
		go func() { io.CopyN(c, zeros{}, size); close(sent) }()
		io.CopyN(io.Discard, c, size)
		<-sent
		c.CloseWrite()
		io.Copy(io.Discard, c)
	})
	var wg sync.WaitGroup
	begin := time.Now()
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			peer, remote := peer4, remote4
			if i%2 == 1 {
				peer, remote = peer6, remote6
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			c, err := s.hosts[peer].DialTCP(ctx, netip.AddrPortFrom(remote, port))
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			go io.CopyN(c, zeros{}, size)
			got := 0
			for b := make([]byte, 65536); got < size; {
				c.SetReadDeadline(time.Now().Add(8 * time.Second))
				n, err := c.Read(b)
				got += n
				if err != nil {
					t.Errorf("loss 1/%d: stopped after %d of %d bytes: %v", loss, got, size, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	took := time.Since(begin)
	t.Logf("loss 1/%d: %v, %.0f Mbit/s in each direction", loss, took.Round(time.Millisecond), 12*size*8/took.Seconds()/1e6)
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { return len(b), nil }
