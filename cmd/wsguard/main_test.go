package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/internal/config"
	"github.com/K4NAgod/wsguard/internal/selfcert"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func newKey(t *testing.T) (priv, pub string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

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
	dir := t.TempDir()
	certPEM, keyPEM, err := selfcert.Generate([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for f, b := range map[string][]byte{cert: certPEM, key: keyPEM} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	block, _ := pem.Decode(certPEM)
	keyA, pubA := newKey(t)
	keyB, pubB := newKey(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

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
`, keyB, selfcert.Pin(block.Bytes), pubA, scheme, addr))

	sl, err := server.ListenTCPAddrPort(netip.MustParseAddrPort("10.9.0.1:7"))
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
	c, err := client.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.9.0.1:7"))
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

func start(t *testing.T, text string) *netstack.Net {
	t.Helper()
	cfg, err := config.Parse(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{cfg.Addresses[0].Addr()}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- run(ctx, cfg, dev, device.NewLogger(device.LogLevelError, ""), func() error { close(ready); return nil })
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return tnet
}

func TestSelectRoutes(t *testing.T) {
	p := netip.MustParsePrefix
	cfg := &config.Config{
		Addresses: []netip.Prefix{p("10.9.0.2/24")},
		Peers: []config.Peer{{AllowedIPs: []netip.Prefix{
			p("10.9.0.0/24"), p("0.0.0.0/0"), p("192.168.5.7/24"), p("203.0.113.0/24"), p("::/0"),
		}}},
	}
	got := selectRoutes(cfg, []netip.Addr{netip.MustParseAddr("::ffff:203.0.113.9")})
	want := []netip.Prefix{p("192.168.5.0/24"), p("::/0")}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
