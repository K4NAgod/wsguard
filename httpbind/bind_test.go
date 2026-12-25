package httpbind_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/httpbind"
	"github.com/K4NAgod/wsguard/internal/selfcert"
	"github.com/K4NAgod/wsguard/internal/wgtest"
	"golang.zx2c4.com/wireguard/conn"
)

// server is a Bind behind real loopback TCP and UDP sockets on one port.
type server struct {
	t    *testing.T
	bind *httpbind.Bind
	tls  *tls.Config
	port int
	stop func()
}

func newServer(t *testing.T, cfg *tls.Config, opts httpbind.Options) *server {
	s := &server{t: t, bind: httpbind.New(opts), tls: cfg}
	s.start()
	t.Cleanup(func() { s.stop() })
	return s
}

func (s *server) start() {
	s.t.Helper()
	var ln net.Listener
	var pc net.PacketConn
	var err error
	for range 20 { // the port must be free for both TCP and UDP
		if ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", s.port)); err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if pc, err = net.ListenPacket("udp", ln.Addr().String()); err == nil {
			break
		}
		ln.Close()
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		s.t.Fatal(err)
	}
	s.port = ln.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := httpbind.Serve(ctx, ln, pc, s.tls, s.bind); err != nil {
			s.t.Error(err)
		}
	}()
	s.stop = func() { cancel(); <-done; pc.Close() }
}

// eventLog collects connection state changes.
type eventLog struct {
	t  *testing.T
	mu sync.Mutex
	s  []string
}

func (l *eventLog) Logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.s = append(l.s, fmt.Sprintf(f, a...))
}

func (l *eventLog) wait(substr string, d time.Duration) {
	l.t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		l.mu.Lock()
		ok := strings.Contains(strings.Join(l.s, "\n"), substr)
		l.mu.Unlock()
		if ok {
			return
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.t.Fatalf("no %q after %v; events:\n%s", substr, d, strings.Join(l.s, "\n"))
}

func (l *eventLog) reset() { l.mu.Lock(); l.s = nil; l.mu.Unlock() }

// blockableUDP is a UDP socket behind a firewall that can be switched on.
type blockableUDP struct {
	net.PacketConn
	blocked *atomic.Bool
}

func (c blockableUDP) WriteTo(p []byte, a net.Addr) (int, error) {
	if c.blocked.Load() {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, a)
}

func (c blockableUDP) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, a, err := c.PacketConn.ReadFrom(p)
		if err != nil || !c.blocked.Load() {
			return n, a, err
		}
	}
}

type env struct {
	*wgtest.Pair
	srv     *server
	log     *eventLog
	blocked atomic.Bool // UDP
}

func setup(t *testing.T, scheme string, udpBlocked bool) *env {
	t.Helper()
	srvTLS, cliTLS, err := selfcert.ForTest("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	e := &env{log: &eventLog{t: t}}
	e.blocked.Store(udpBlocked)
	e.srv = newServer(t, srvTLS, httpbind.Options{Token: "secret"})
	cb := httpbind.New(httpbind.Options{
		Token:         "secret",
		TLSConfig:     cliTLS,
		FallbackDelay: 300 * time.Millisecond,
		ProbeInterval: 500 * time.Millisecond,
		Logf:          e.log.Logf,
		ListenUDP: func(netip.Addr) (net.PacketConn, error) {
			c, err := net.ListenPacket("udp", "127.0.0.1:0")
			return blockableUDP{c, &e.blocked}, err
		},
	})
	e.Pair, err = wgtest.NewPair(e.srv.bind, cb, fmt.Sprintf("%s://127.0.0.1:%d/tunnel", scheme, e.srv.port), httpbind.MTU)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Pair.Close)

	l, err := e.Server.ListenTCP(netip.AddrPortFrom(wgtest.ServerIP, 7))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	return e
}

func (e *env) dial(t *testing.T) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := e.Client.DialTCP(ctx, netip.AddrPortFrom(wgtest.ServerIP, 7))
	if err != nil {
		e.log.mu.Lock()
		defer e.log.mu.Unlock()
		t.Fatalf("dial through tunnel: %v; events: %q", err, e.log.s)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func echo(t *testing.T, c net.Conn, size int) {
	t.Helper()
	c.SetDeadline(time.Now().Add(45 * time.Second))
	msg := strings.Repeat("0123456789abcdef", size/16)
	go io.WriteString(c, msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("echo: %v", err)
	}
	if string(got) != msg {
		t.Fatal("echo: data corrupted")
	}
}

var modes = map[string]string{"https": "h3", "h3": "h3", "h2": "h2", "wss": "http/1.1"}

func TestTunnel(t *testing.T) {
	for scheme, mode := range modes {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			e := setup(t, scheme, false)
			echo(t, e.dial(t), 4<<20)
			e.log.wait("connected via "+mode, time.Second)
		})
	}
}

// Restarting the HTTP server must not break TCP connections inside the tunnel,
// nor force a new WireGuard handshake.
func TestReconnectKeepsSession(t *testing.T) {
	for scheme, mode := range modes {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			e := setup(t, scheme, false)
			c := e.dial(t)
			echo(t, c, 64<<10)
			before := handshake(t, e.Pair)
			for range 2 {
				e.log.reset()
				e.srv.stop()
				e.srv.start()
				start := time.Now()
				echo(t, c, 64<<10)
				e.log.wait("connected via "+mode, time.Second)
				t.Logf("recovered in %v", time.Since(start).Round(time.Millisecond))
			}
			if after := handshake(t, e.Pair); after != before {
				t.Fatalf("handshake repeated: %s -> %s", before, after)
			}
		})
	}
}

// With UDP blocked, https:// must come up on h2, then move to h3 once UDP works.
func TestFallbackThenUpgrade(t *testing.T) {
	t.Parallel()
	e := setup(t, "https", true)
	start := time.Now()
	c := e.dial(t)
	t.Logf("up on h2 in %v", time.Since(start).Round(time.Millisecond))
	e.log.wait("connected via h2", time.Second)
	echo(t, c, 64<<10)
	before := handshake(t, e.Pair)

	e.blocked.Store(false)
	e.log.wait("moved from h2 to h3", 20*time.Second)
	echo(t, c, 1<<20)
	if after := handshake(t, e.Pair); after != before {
		t.Fatalf("handshake repeated: %s -> %s", before, after)
	}
}

// UDP that stops working mid-session must lead to h2 without breaking the tunnel.
func TestUDPBlockedMidSession(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the QUIC idle timeout")
	}
	t.Parallel()
	e := setup(t, "https", false)
	c := e.dial(t)
	echo(t, c, 64<<10)
	e.log.wait("connected via h3", time.Second)

	e.blocked.Store(true)
	start := time.Now()
	echo(t, c, 64<<10)
	e.log.wait("connected via h2", time.Second)
	t.Logf("recovered in %v", time.Since(start).Round(100*time.Millisecond))
}

// The device closes and reopens its Bind on down/up.
func TestDownUp(t *testing.T) {
	t.Parallel()
	e := setup(t, "https", false)
	c := e.dial(t)
	echo(t, c, 16<<10)
	if err := e.ClientDev.Down(); err != nil {
		t.Fatal(err)
	}
	if err := e.ClientDev.Up(); err != nil {
		t.Fatal(err)
	}
	echo(t, c, 16<<10)
}

// A full packet at httpbind.MTU must get through h3 on a fresh connection, before
// path MTU discovery has raised the limit for datagrams.
func TestFullPacketOnFreshH3(t *testing.T) {
	t.Parallel()
	srvTLS, cliTLS, err := selfcert.ForTest("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer(t, srvTLS, httpbind.Options{})
	recv, _, err := srv.bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.bind.Close()
	cb := httpbind.New(httpbind.Options{TLSConfig: cliTLS})
	if _, _, err := cb.Open(0); err != nil {
		t.Fatal(err)
	}
	defer cb.Close()
	ep, err := cb.ParseEndpoint(fmt.Sprintf("h3://127.0.0.1:%d", srv.port))
	if err != nil {
		t.Fatal(err)
	}
	const size = httpbind.MTU + 32 // WireGuard transport header and tag
	if err := cb.Send([][]byte{make([]byte, size)}, ep); err != nil {
		t.Fatal(err)
	}
	got := make(chan int, 1)
	go func() {
		sizes := make([]int, 1)
		recv[0]([][]byte{make([]byte, 65535)}, sizes, make([]conn.Endpoint, 1))
		got <- sizes[0]
	}()
	select {
	case n := <-got:
		if n != size {
			t.Fatalf("got %d bytes, want %d", n, size)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("full-size packet was dropped")
	}
}

// The largest UDP packets of Steam's network library must pass unfragmented, in
// both directions and in every mode.
func TestLargeUDP(t *testing.T) {
	const payload = 1300
	if httpbind.MTU < payload+28 {
		t.Fatalf("MTU %d is too small", httpbind.MTU)
	}
	for scheme := range modes {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			e := setup(t, scheme, false)
			at := netip.AddrPortFrom(wgtest.ServerIP, 9)
			s, err := e.Server.ListenUDP(at)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			go func() {
				buf := make([]byte, 2048)
				for {
					n, from, err := s.ReadFrom(buf)
					if err != nil {
						return
					}
					s.WriteTo(buf[:n], from)
				}
			}()
			c, err := e.Client.DialUDP(at)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			const count = 100
			for i := range count {
				msg := bytes.Repeat([]byte{byte(i)}, payload)
				if _, err := c.Write(msg); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, 2048)
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				if n, err := c.Read(got); err != nil || !bytes.Equal(got[:n], msg) {
					t.Fatalf("packet %d: got %d bytes, %v", i, n, err)
				}
			}
		})
	}
}

func TestUnauthorized(t *testing.T) {
	t.Parallel()
	srvTLS, cliTLS, err := selfcert.ForTest("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer(t, srvTLS, httpbind.Options{Token: "secret"})
	if _, _, err := srv.bind.Open(0); err != nil {
		t.Fatal(err)
	}
	defer srv.bind.Close()

	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: cliTLS}}
	resp, err := hc.Get(fmt.Sprintf("https://127.0.0.1:%d/", srv.port))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("plain GET: %s", resp.Status)
	}

	for scheme := range modes {
		log := &eventLog{t: t}
		cb := httpbind.New(httpbind.Options{Token: "wrong", TLSConfig: cliTLS, Logf: log.Logf})
		if _, _, err := cb.Open(0); err != nil {
			t.Fatal(err)
		}
		ep, err := cb.ParseEndpoint(fmt.Sprintf("%s://127.0.0.1:%d", scheme, srv.port))
		if err != nil {
			t.Fatal(err)
		}
		cb.Send([][]byte{make([]byte, 148)}, ep)
		log.wait("404", 5*time.Second)
		cb.Close()
	}
}

func TestParseEndpoint(t *testing.T) {
	b := httpbind.New(httpbind.Options{})
	for _, s := range []string{"https://h/x", "h3://h", "h2://[2001:db8::1]:8443/", "wss://example.com:8443/x?y=1"} {
		ep, err := b.ParseEndpoint(s)
		if err != nil {
			t.Fatal(err)
		}
		if ep.DstToString() != s {
			t.Errorf("round trip: got %q want %q", ep.DstToString(), s)
		}
	}
	for _, s := range []string{"1.2.3.4:51820", "http://example.com", "https://", "https://:443"} {
		if _, err := b.ParseEndpoint(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func handshake(t *testing.T, p *wgtest.Pair) string {
	t.Helper()
	s, err := p.ClientDev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "last_handshake_time_") {
			out = append(out, l)
		}
	}
	return strings.Join(out, " ")
}
