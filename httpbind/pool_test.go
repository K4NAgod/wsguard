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
	n, err := c.Conn.Write(p)
	c.sent.Add(int64(n))
	return n, err
}

func (c *countedConn) Close() error {
	c.all.mu.Lock()
	c.all.open = slices.DeleteFunc(c.all.open, func(o *countedConn) bool { return o == c })
	c.all.mu.Unlock()
	return c.Conn.Close()
}

func TestSeveralConnections(t *testing.T) {
	for scheme, mode := range map[string]string{"wss": "http/1.1", "h2": "h2"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			srvTLS, cliTLS, err := selfcert.ForTest("127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			srv := newServer(t, srvTLS, httpbind.Options{Token: "secret"})
			log, conns := &eventLog{t: t}, &countedConns{}
			p, err := wgtest.NewPair(srv.bind, httpbind.New(httpbind.Options{
				Token:       "secret",
				TLSConfig:   cliTLS,
				Connections: 3,
				Logf:        log.Logf,
				DialTCP:     conns.dial,
			}), fmt.Sprintf("%s://127.0.0.1:%d/", scheme, srv.port), httpbind.MTU)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(p.Close)
			l, err := p.Server.ListenTCP(netip.AddrPortFrom(wgtest.ServerIP, 7))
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
			e := &env{Pair: p, srv: srv, log: log}

			first := e.dial(t)
			conns.wait(t, 3)
			log.wait("connected via "+mode+", 3 connections", time.Second)
			before := handshake(t, p)

			all := func(size int) {
				t.Helper()
				var wg sync.WaitGroup
				for range 12 {
					c := e.dial(t)
					wg.Go(func() { echo(t, c, size) })
				}
				wg.Go(func() { echo(t, first, size) })
				wg.Wait()
			}
			all(2 << 20)
			for i, c := range conns.wait(t, 3)[1:] { // the first is for light traffic
				// Both ends spread the transfers by themselves.
				if s, g := c.sent.Load(), c.gotten.Load(); s < 1<<20 || g < 1<<20 {
					t.Errorf("connection %d: %d bytes sent, %d received", i, s, g)
				}
			}

			// Losing an extra connection disturbs only a little, and it comes back.
			log.reset()
			lost := conns.wait(t, 3)[1]
			lost.Conn.Close()
			all(256 << 10)
			for end := time.Now().Add(10 * time.Second); slices.Contains(conns.list(), lost); time.Sleep(10 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatal("the lost connection is still in use")
				}
			}
			conns.wait(t, 3)
			log.mu.Lock()
			if len(log.s) != 0 {
				t.Errorf("the tunnel reconnected: %q", log.s)
			}
			log.mu.Unlock()

			// The others end with the first one, and all come back.
			conns.wait(t, 3)[0].Conn.Close()
			log.wait("connected via "+mode, 10*time.Second)
			all(256 << 10)
			conns.wait(t, 3)
			if after := handshake(t, p); after != before {
				t.Errorf("handshake repeated: %s -> %s", before, after)
			}

			if err := p.ClientDev.Down(); err != nil {
				t.Fatal(err)
			}
			conns.wait(t, 0)
		})
	}
}
