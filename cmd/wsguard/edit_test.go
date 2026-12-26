package main

import (
	"bufio"
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func editFile(file string, lines ...string) (string, error) {
	var out strings.Builder
	w := &wizard{in: bufio.NewReader(strings.NewReader(strings.Join(lines, "\n") + "\n")), out: &out, files: map[string]string{}}
	err := w.edit(file)
	return out.String(), err
}

// must runs the editor and fails the test on an error.
func must(t *testing.T, file string, lines ...string) string {
	t.Helper()
	out, err := editFile(file, lines...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return out
}

// After changing everything that both sides share, an old and a new client must
// still connect with the files as they are.
func TestEditServer(t *testing.T) {
	dir := t.TempDir()
	if out, err := answer(dir, "1", "1", "127.0.0.1", "4443", "1", "10.8.0.0/24", "2", "1"); err != nil {
		t.Fatal(err, out)
	}
	conf := filepath.Join(dir, "server.conf")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	oldPin := read(t, dir, "cert.pem")

	must(t, conf, "2", "4", "bad", ":"+port, "5") // Listen
	must(t, conf, "2", "3", "random", "5")        // Token
	must(t, conf, "2", "7", "new", "/new", "5")   // Path
	must(t, conf, "2", "6", "h2", "5")            // Protocols
	must(t, conf, "2", "8", "1", "5")             // certificate
	must(t, conf, "2", "4", "-", "", "5")         // the last listener stays
	if read(t, dir, "cert.pem") == oldPin {
		t.Error("certificate not replaced")
	}
	for _, f := range []string{"client1.conf", "client2.conf"} {
		if s := read(t, dir, f); !strings.Contains(s, "Endpoint = h2://127.0.0.1:"+port+"/new\n") {
			t.Error(s)
		}
	}
	out := must(t, conf, "3", "1", "client1", "bad name", "phone", "10.8.0.2", "10.9.0.9", "", "5")
	if n := strings.Count(out, "无效"); n != 4 {
		t.Errorf("%d answers refused, want 4:\n%s", n, out)
	}
	must(t, conf, "4", "1", "n", "4", "1", "y", "5") // client1
	if _, err := os.Stat(filepath.Join(dir, "client1.conf")); err == nil {
		t.Error("client1.conf still exists")
	}
	_, pub := newKeyPair()
	must(t, conf, "3", "2", "", "", pub, "5") // gets the free name and address
	s := read(t, dir, "server.conf")
	if !strings.HasSuffix(s, "\n\n# client1\n[Peer]\nPublicKey = "+pub+"\nAllowedIPs = 10.8.0.2/32\n") || strings.Count(s, "[Peer]") != 3 {
		t.Error(s)
	}
	if out := must(t, conf, "1", "5"); strings.Contains(out, "PrivateKey = ") && !strings.Contains(out, "PrivateKey = （已隐藏）") {
		t.Error(out)
	}

	abs := strings.NewReplacer("= cert.pem", "= "+filepath.Join(dir, "cert.pem"), "= key.pem", "= "+filepath.Join(dir, "key.pem"))
	server := start(t, abs.Replace(s))
	sl, err := server.ListenTCP(netip.MustParseAddrPort("10.8.0.1:7"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := sl.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "hello")
			c.Close()
		}
	}()
	for _, f := range []string{"client2.conf", "phone.conf"} {
		client := start(t, read(t, dir, f))
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, err := client.DialTCP(ctx, netip.MustParseAddrPort("10.8.0.1:7"))
		if err != nil {
			t.Fatal(f, err)
		}
		if b, err := io.ReadAll(c); string(b) != "hello" {
			t.Errorf("%s: got %q, %v", f, b, err)
		}
	}
}

// A file without the comment, as written by hand or by an earlier version.
func TestEditOldServer(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "server.conf")
	priv, _ := newKeyPair()
	_, pub := newKeyPair()
	os.WriteFile(conf, []byte("\ufeff[Interface] # mine\r\nPrivateKey = "+priv+"\r\nAddress = 10.9.0.1/30 # keep\r\nProxyListen = :80\r\n[Peer]\r\nPublicKey = "+pub+"\r\nAllowedIPs = 10.9.0.2/32\r\n"), 0o600)
	// The /30 is full, so there is no address to offer.
	if _, err := editFile(conf, "3", "1", "", ""); err == nil {
		t.Error("offered an address of a full subnet")
	}
	out := must(t, conf, "2", "1", "10.9.0.1/24", "3", "1", "", "", "wss://vpn.example.com/", "5")
	must(t, conf, "2", "9", "yes", "3", "1", "", "", "", "", "5") // NAT, and a client that uses it
	if s := read(t, dir, "client2.conf"); !strings.Contains(s, "DNS = 1.1.1.1, 8.8.8.8\n") || !strings.Contains(s, "AllowedIPs = 0.0.0.0/0, ::/0\n") {
		t.Error(s)
	}
	if s := read(t, dir, "client1.conf"); !strings.Contains(s, "Endpoint = wss://vpn.example.com/\n") || !strings.Contains(s, "Address = 10.9.0.3/24\n") || strings.Contains(s, "CertSHA256") {
		t.Error(s, out)
	}
	if s := read(t, dir, "server.conf"); !strings.HasPrefix(s, "[Interface] # mine\nPrivateKey = ") || !strings.Contains(s, "\n# ClientEndpoint = wss://vpn.example.com/\nNAT = yes\n[Peer]\n") {
		t.Error(s)
	}
	must(t, conf, "4", "1", "y", "5") // must not take the comment above [Peer] along
	if s := read(t, dir, "server.conf"); !strings.Contains(s, "# ClientEndpoint = ") || strings.Contains(s, pub) {
		t.Error(s)
	}
}

// IPv6 for a tunnel that was made without, then other addresses, then none again.
func TestEditIPv6(t *testing.T) {
	dir := t.TempDir()
	if out, err := answer(dir, "1", "5", "vpn.example.com", "", "", "10.9.0.0/24", "2", "2", "-", "-"); err != nil {
		t.Fatal(err, out)
	}
	conf := filepath.Join(dir, "server.conf")
	before, client := read(t, dir, "server.conf"), read(t, dir, "client2.conf")
	check := func(net string) {
		t.Helper()
		s, c := read(t, dir, "server.conf"), read(t, dir, "client2.conf")
		if !strings.Contains(s, "\nAddress = 10.9.0.1/24, "+net+"1/64\n") || !strings.Contains(s, "\nAllowedIPs = 10.9.0.3/32, "+net+"3/128\n") ||
			!strings.Contains(c, "\nAddress = 10.9.0.3/24, "+net+"3/64\n") || !strings.Contains(c, "\nAllowedIPs = "+everything+"\n") {
			t.Error(s, c)
		}
	}
	must(t, conf, "2", "10", "10.0.0.0/8", "fd00::/112", "fd00:9::5/64", "5")
	check("fd00:9::")
	must(t, conf, "3", "1", "phone", "", "1", "-", "5")
	if s := read(t, dir, "phone.conf"); !strings.Contains(s, "\nAddress = 10.9.0.4/24, fd00:9::4/64\n") {
		t.Error(s)
	}
	if s := read(t, dir, "server.conf"); !strings.HasSuffix(s, "\nAllowedIPs = 10.9.0.4/32, fd00:9::4/128\n") {
		t.Error(s)
	}
	must(t, conf, "4", "3", "y", "5")
	must(t, conf, "2", "10", "2001:db8:1:2::/64", "5")
	check("2001:db8:1:2::")
	must(t, conf, "2", "10", "-", "5")
	if s, c := read(t, dir, "server.conf"), read(t, dir, "client2.conf"); strings.TrimSpace(s) != strings.TrimSpace(before) || c != client {
		t.Error(s, c)
	}
	must(t, conf, "2", "10", "random", "5")
	if c, err := parse(newConfFile(read(t, dir, "server.conf"))); err != nil || len(c.Addresses) != 2 || !c.Addresses[1].Addr().IsPrivate() {
		t.Error(c, err)
	}
}

func TestEditClient(t *testing.T) {
	dir := t.TempDir()
	_, pub := newKeyPair()
	if out, err := answer(dir, "2", "2", "wss://vpn.example.com/p", "", "", pub, "", "", "10.9.0.2/24", "0.0.0.0/0", "-"); err != nil {
		t.Fatal(err, out)
	}
	conf := filepath.Join(dir, "client.conf")
	must(t, conf, "2", "11", "10.9.0.0/24", "2", "9", "http://x", "h3://vpn.example.com/p", "2", "3", "tok", "2", "12", "-", "2", "6", "9", "8", "2", "7", "8", "9", "2", "8", "0", "53, 5000-5010", "3")
	c, err := parse(newConfFile(read(t, dir, "client.conf")))
	if err != nil {
		t.Fatal(err)
	}
	if p := c.Peers[0]; c.Token != "tok" || p.Endpoint != "h3://vpn.example.com/p" || p.AllowedIPs[0].String() != "10.9.0.0/24" || p.Keepalive != 0 || c.Connections != 8 || c.TryPaths != 9 || len(c.DirectUDPPorts) != 2 {
		t.Errorf("%+v", c)
	}
	// An early end of the input changes nothing.
	before := read(t, dir, "client.conf")
	if _, err := editFile(conf, "2", "7"); err == nil || read(t, dir, "client.conf") != before {
		t.Error("changed after an early end")
	}
}

func TestLogFile(t *testing.T) {
	name := filepath.Join(t.TempDir(), "log")
	l, err := openLog(name, 100)
	if err != nil {
		t.Fatal(err)
	}
	lg := log.New(l, "", 0)
	for range 10 {
		lg.Print(strings.Repeat("x", 39))
	}
	l.f.Close()
	for _, f := range []string{name, name + ".1"} {
		if fi, err := os.Stat(f); err != nil || fi.Size() != 80 {
			t.Error(f, fi, err)
		}
	}
}
