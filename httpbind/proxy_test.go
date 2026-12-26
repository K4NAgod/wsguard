package httpbind_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/httpbind"
	"github.com/K4NAgod/wsguard/internal/selfcert"
	"github.com/K4NAgod/wsguard/internal/wgtest"
	"github.com/quic-go/quic-go/http3"
)

// TestBehindReverseProxy uses a front like nginx or a CDN: it terminates TLS,
// speaks HTTP/2 without RFC 8441 and HTTP/3 without WebTransport, and forwards
// only HTTP/1.1 Upgrade. Every mode but h3 must get through, and https:// must
// not wait for FallbackDelay, as the front's SETTINGS tell it at once.
func TestBehindReverseProxy(t *testing.T) {
	for _, scheme := range []string{"https", "h2", "wss"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			srvLog, cliLog := &eventLog{t: t}, &eventLog{t: t}
			sb := httpbind.New(httpbind.Options{Token: "secret", Logf: srvLog.Logf})
			back, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go httpbind.ServeProxied(ctx, back, sb)

			srvTLS, cliTLS, err := selfcert.ForTest("127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			rp := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: back.Addr().String()})
			front := httptest.NewUnstartedServer(rp)
			front.TLS = srvTLS.Clone()
			front.EnableHTTP2 = true
			front.StartTLS()
			defer front.Close()
			pc, err := net.ListenPacket("udp", front.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			h3 := &http3.Server{Handler: rp, TLSConfig: http3.ConfigureTLSConfig(srvTLS.Clone())}
			defer h3.Close()
			go h3.Serve(pc)

			cb := httpbind.New(httpbind.Options{
				Token: "secret", TLSConfig: cliTLS, Logf: cliLog.Logf, FallbackDelay: time.Minute,
			})
			p, err := wgtest.NewPair(sb, cb, fmt.Sprintf("%s://%s/", scheme, front.Listener.Addr()), httpbind.MTU)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			cliLog.wait("connected via http/1.1", 5*time.Second)
			srvLog.wait("127.0.0.1: connected", time.Second) // from X-Forwarded-For

			l, err := p.Server.ListenTCP(netip.AddrPortFrom(wgtest.ServerIP, 7))
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				if c, err := l.Accept(); err == nil {
					io.Copy(c, c)
				}
			}()
			echo(t, (&env{Pair: p, log: cliLog}).dial(t), 1<<20)
		})
	}
}

// Stopping the server must also end connections it no longer owns.
func TestServeProxiedStopsUpgradedConnections(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log := &eventLog{t: t}
	b := httpbind.New(httpbind.Options{Logf: log.Logf})
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	done := make(chan error, 1)
	go func() { done <- httpbind.ServeProxied(ctx, ln, b) }()

	// One connection is in use, the other has not sent anything yet.
	for _, message := range []string{"\x82\x81\x00\x00\x00\x00x", ""} {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
			"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nX-Forwarded-For: 198.51.100.7, 203.0.113.9\r\n\r\n"+message)
		if _, err := c.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	log.wait("203.0.113.9: connected", 2*time.Second)
	cancel()
	log.wait("203.0.113.9: disconnected", 2*time.Second)
	if err := <-done; err != nil {
		t.Error(err)
	}
}
