package httpbind_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/httpbind"
	"github.com/K4NAgod/wsguard/internal/selfcert"
	"github.com/K4NAgod/wsguard/internal/wgtest"
)

// countedConns are the open TCP connections of a client, oldest first.
type countedConns struct {
	mu   sync.Mutex
	open []*countedConn
}

type countedConn struct {
	net.Conn
	all          *countedConns
	sent, gotten atomic.Int64
	silent       atomic.Bool // the other side does not notice when it is closed
}

func (a *countedConns) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	nc, err := new(net.Dialer).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	c := &countedConn{Conn: nc, all: a}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.open = append(a.open, c)
	return c, nil
}

func (a *countedConns) list() []*countedConn {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.open)
}

func (a *countedConns) wait(t *testing.T, want int) []*countedConn {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		l := a.list()
		if len(l) == want {
			return l
		}
		if time.Now().After(end) {
			t.Fatalf("%d connections open, want %d", len(l), want)
		}
	}
}

func (c *countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.gotten.Add(int64(n))
	return n, err
}

func (c *countedConn) Write(p []byte) (int, error) {
	if c.silent.Load() {
		return len(p), nil // such as the goodbye of TLS
	}
	n, err := c.Conn.Write(p)
	c.sent.Add(int64(n))
	return n, err
}

func (c *countedConn) Close() error {
	c.all.mu.Lock()
	c.all.open = slices.DeleteFunc(c.all.open, func(o *countedConn) bool { return o == c })
	c.all.mu.Unlock()
	if c.silent.Load() {
		return c.Conn.SetDeadline(time.Now())
	}
	return c.Conn.Close()
}

func TestLanes(t *testing.T) {
	const lanes = 4
	for scheme, mode := range map[string]string{"wss": "http/1.1", "h2": "h2"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			e, conns := setupLanes(t, scheme, lanes)
			first := e.dial(t)
			echo(t, first, 16)
			l := conns.wait(t, lanes)
			e.log.wait(fmt.Sprintf("(%d): connected via %s", lanes, mode), 5*time.Second)
			before := handshake(t, e.Pair)

			all := func(size int) {
				t.Helper()
				var wg sync.WaitGroup
				for range 24 {
					c := e.dial(t)
					wg.Go(func() { echo(t, c, size) })
				}
				wg.Go(func() { echo(t, first, size) })
				wg.Wait()
			}
			all(512 << 10)
			for i, c := range l {
				// Both ends spread the transfers by themselves.
				if s, g := c.sent.Load(), c.gotten.Load(); s < 256<<10 || g < 256<<10 {
					t.Errorf("connection %d: %d bytes sent, %d received", i, s, g)
				}
			}

			// Any lane can be lost at any time, and comes back.
			for _, c := range l {
				c.Conn.Close()
				all(64 << 10)
				for end := time.Now().Add(10 * time.Second); slices.Contains(conns.list(), c); time.Sleep(10 * time.Millisecond) {
					if time.Now().After(end) {
						t.Fatal("the lost connection is still in use")
					}
				}
				conns.wait(t, lanes)
			}

			// A restart of the server ends all of them.
			e.srv.stop()
			e.srv.start()
			start := time.Now()
			echo(t, first, 16<<10)
			t.Logf("recovered in %v", time.Since(start).Round(time.Millisecond))
			conns.wait(t, lanes)
			all(64 << 10)
			if after := handshake(t, e.Pair); after != before {
				t.Errorf("handshake repeated: %s -> %s", before, after)
			}

			if err := e.ClientDev.Down(); err != nil {
				t.Fatal(err)
			}
			if err := e.ClientDev.Up(); err != nil {
				t.Fatal(err)
			}
			echo(t, first, 16<<10)
			conns.wait(t, lanes)
			all(64 << 10)
			if err := e.ClientDev.Down(); err != nil {
				t.Fatal(err)
			}
			conns.wait(t, 0)
		})
	}
}

// A client whose network changes connects again while the server still takes the old
// connections for alive. The new ones must replace them.
func TestLanesReplaced(t *testing.T) {
	t.Parallel()
	const lanes = 3
	e, conns := setupLanes(t, "wss", lanes)
	c := e.dial(t)
	echo(t, c, 16)
	for _, old := range conns.wait(t, lanes) {
		t.Cleanup(func() { old.Conn.Close() })
		old.silent.Store(true) // the server hears nothing more, not even a FIN
		old.Close()
	}
	start := time.Now()
	for range 12 {
		echo(t, e.dial(t), 16<<10)
	}
	t.Logf("recovered in %v", time.Since(start).Round(time.Millisecond))
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

// More than one connection is only for those who ask for it.
func TestOneConnectionByDefault(t *testing.T) {
	t.Parallel()
	e, conns := setupLanes(t, "wss", 0)
	echo(t, e.dial(t), 1<<20)
	conns.wait(t, 1)

	e, conns = setupLanes(t, "https", 3)
	echo(t, e.dial(t), 16)
	e.log.wait("ignoring Connections", time.Second)
}

func setupLanes(t *testing.T, scheme string, lanes int) (*env, *countedConns) {
	conns := &countedConns{}
	return setupDial(t, scheme, httpbind.Options{Connections: lanes, DialTCP: conns.dial}), conns
}

// setupDial makes a tunnel whose client uses o.
func setupDial(t *testing.T, scheme string, o httpbind.Options) *env {
	srvTLS, cliTLS, err := selfcert.ForTest("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	e := &env{log: &eventLog{t: t}, srv: newServer(t, srvTLS, httpbind.Options{Token: "secret"})}
	o.Token, o.TLSConfig, o.Logf = "secret", cliTLS, e.log.Logf
	e.Pair, err = wgtest.NewPair(e.srv.bind, httpbind.New(o), fmt.Sprintf("%s://127.0.0.1:%d/", scheme, e.srv.port), httpbind.MTU)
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
