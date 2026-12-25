package main

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/httpbind"
	"github.com/K4NAgod/wsguard/internal/config"
	"github.com/K4NAgod/wsguard/internal/selfcert"
	"github.com/K4NAgod/wsguard/internal/wgtest"
	"golang.zx2c4.com/wireguard/device"
)

// TestRun drives both roles from configuration files, with everything real but
// the network interface, for every way a server can be opened.
func TestRun(t *testing.T) {
	for _, tc := range []struct{ name, protocols, scheme string }{
		{"both by default", "", "https"},
		{"h2 only", "Protocols = h2", "https"},
		{"h3 only", "Protocols = h3", "https"},
		{"both, forced h2", "Protocols = h2, h3", "h2"},
		{"both, forced h3", "Protocols = h2, h3", "h3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tcp, udp := testRun(t, tc.protocols, tc.scheme)

			// Exactly the selected ports must be taken.
			if want := tc.protocols != "Protocols = h3"; tcp != want {
				t.Errorf("TCP open: %v, want %v", tcp, want)
			}
			if want := tc.protocols != "Protocols = h2"; udp != want {
				t.Errorf("UDP open: %v, want %v", udp, want)
			}
		})
	}
}

func testRun(t *testing.T, protocols, scheme string) (tcpOpen, udpOpen bool) {
	cert, key, pin, addr := newServer(t)
	keyA, pubA := newKeyPair()
	keyB, pubB := newKeyPair()

	server := start(t, fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.9.0.1/24
Listen = %s
%s
Path = /secret
Token = tok
Cert = %s
Key = %s
[Peer]
PublicKey = %s
AllowedIPs = 10.9.0.2/32
`, keyA, addr, protocols, cert, key, pubB))
	client := start(t, fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.9.0.2/24
Token = tok
CertSHA256 = %s
[Peer]
PublicKey = %s
AllowedIPs = 10.9.0.0/24
Endpoint = %s://%s/secret
PersistentKeepalive = 25
`, keyB, pin, pubA, scheme, addr))

	sl, err := server.ListenTCP(netip.MustParseAddrPort("10.9.0.1:7"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := sl.Accept()
		if err == nil {
			io.WriteString(c, "hello")
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := client.DialTCP(ctx, netip.MustParseAddrPort("10.9.0.1:7"))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(c); string(b) != "hello" {
		t.Fatalf("got %q, %v", b, err)
	}
	if l, err := net.Listen("tcp", addr); err != nil {
		tcpOpen = true
	} else {
		l.Close()
	}
	if pc, err := net.ListenPacket("udp", addr); err != nil {
		udpOpen = true
	} else {
		pc.Close()
	}
	return tcpOpen, udpOpen
}

// newServer returns the files and the pin of a new certificate, and a free address.
func newServer(t *testing.T) (cert, key, pin, addr string) {
	t.Helper()
	dir := t.TempDir()
	certPEM, keyPEM, err := selfcert.Generate([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for f, b := range map[string][]byte{cert: certPEM, key: keyPEM} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	block, _ := pem.Decode(certPEM)
	for free := false; !free; {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = l.Addr().String()
		if pc, err := net.ListenPacket("udp", addr); err == nil { // it can be taken for UDP only
			free = true
			pc.Close()
		}
		l.Close()
	}
	return cert, key, selfcert.Pin(block.Bytes), addr
}

func start(t *testing.T, text string) *wgtest.Net {
	t.Helper()
	tnet, _ := startStop(t, text)
	return tnet
}

// startStop also returns a function that stops the tunnel early.
func startStop(t *testing.T, text string) (*wgtest.Net, func()) {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	dev, tnet, err := wgtest.NewTUN(cfg.Addresses[0].Addr(), 1280)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- run(ctx, cfg, httpbind.Options{}, dev, device.NewLogger(device.LogLevelError, ""), func() error { close(ready); return nil })
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(stop)
	return tnet, stop
}

// A restarted server knows neither the client's address nor its WireGuard session.
// The client must come back by itself, even if it has nothing to send and no
// PersistentKeepalive, or the server cannot reach it.
func TestServerRestart(t *testing.T) {
	for _, scheme := range []string{"wss", "h2", "h3", "https"} {
		for _, sender := range []string{"server", "client"} {
			t.Run(scheme+", "+sender+" sends", func(t *testing.T) {
				t.Parallel()
				testServerRestart(t, scheme, sender == "server")
			})
		}
	}
}

func testServerRestart(t *testing.T, scheme string, serverSends bool) {
	cert, key, pin, addr := newServer(t)
	keyA, pubA := newKeyPair()
	keyB, pubB := newKeyPair()

	serverConfig := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.1/24\nListen = %s\nToken = tok\nCert = %s\nKey = %s\n"+
		"[Peer]\nPublicKey = %s\nAllowedIPs = 10.9.0.2/32\n", keyA, addr, cert, key, pubB)
	server, stop := startStop(t, serverConfig)
	client := start(t, fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/24\nToken = tok\nCertSHA256 = %s\n"+
		"[Peer]\nPublicKey = %s\nAllowedIPs = 10.9.0.0/24\nEndpoint = %s://%s\n", keyB, pin, pubA, scheme, addr))
	reach(t, client, server, "10.9.0.1")

	stop()
	time.Sleep(time.Second) // long enough for a failed attempt to reconnect
	server, _ = startStop(t, serverConfig)
	begin := time.Now()
	if serverSends {
		reach(t, server, client, "10.9.0.2")
	} else {
		reach(t, client, server, "10.9.0.1")
	}
	t.Logf("recovered in %v", time.Since(begin).Round(10*time.Millisecond))
}

// reach waits until a TCP connection through the tunnel works.
func reach(t *testing.T, from, to *wgtest.Net, addr string) {
	t.Helper()
	at := netip.AddrPortFrom(netip.MustParseAddr(addr), 7)
	l, err := to.ListenTCP(at)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for deadline := time.Now().Add(12 * time.Second); ; {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		c, err := from.DialTCP(ctx, at)
		cancel()
		if err == nil {
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s is unreachable: %v", addr, err)
		}
	}
}

func TestSelectRoutes(t *testing.T) {
	p := netip.MustParsePrefix
	cfg := &config.Config{
		Addresses: []netip.Prefix{p("10.9.0.2/24")},
		Peers: []config.Peer{{AllowedIPs: []netip.Prefix{
			p("10.9.0.0/24"), p("0.0.0.0/0"), p("192.168.5.7/24"), p("203.0.113.0/24"), p("::/0"),
		}}},
	}
	direct, around := selectRoutes(cfg, []netip.Addr{netip.MustParseAddr("::ffff:203.0.113.9")})
	if !slices.Equal(direct, []netip.Prefix{p("192.168.5.0/24")}) ||
		!slices.Equal(around, []netip.Prefix{p("0.0.0.0/0"), p("203.0.113.0/24"), p("::/0")}) {
		t.Errorf("got %v and %v", direct, around)
	}
}
