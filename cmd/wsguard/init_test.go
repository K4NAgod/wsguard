package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/internal/config"
	"github.com/K4NAgod/wsguard/internal/selfcert"
)

// answer runs the wizard with one answer per line and returns its output.
func answer(dir string, lines ...string) (string, error) {
	var out strings.Builder
	w := &wizard{in: bufio.NewReader(strings.NewReader(strings.Join(lines, "\n") + "\n")), out: &out, dir: dir, files: map[string]string{}}
	err := w.run()
	return out.String(), err
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Files the wizard writes must give a working tunnel as they are.
func TestInitServer(t *testing.T) {
	for _, mode := range []string{"1", "2", "3"} {
		dir := filepath.Join(t.TempDir(), "new")
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(l.Addr().String())
		l.Close()
		// Bad answers are asked again.
		out, err := answer(dir, "1", "9", mode, "https://x/", "127.0.0.1", "0", port, "1", "10.8.0.0/31", "10.8.0.0/29", "6", "5", "1")
		if err != nil {
			t.Fatal(err, out)
		}
		if n := strings.Count(out, "无效"); n != 5 {
			t.Errorf("%d answers refused, want 5:\n%s", n, out)
		}
		abs := strings.NewReplacer("= cert.pem", "= "+filepath.Join(dir, "cert.pem"), "= key.pem", "= "+filepath.Join(dir, "key.pem"))
		server := start(t, abs.Replace(read(t, dir, "server.conf")))
		client := start(t, read(t, dir, "client5.conf"))
		sl, err := server.ListenTCP(netip.MustParseAddrPort("10.8.0.1:7"))
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			if c, err := sl.Accept(); err == nil {
				io.WriteString(c, "hello")
				c.Close()
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, err := client.DialTCP(ctx, netip.MustParseAddrPort("10.8.0.1:7"))
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(c); string(b) != "hello" {
			t.Errorf("got %q, %v", b, err)
		}
	}
}

func TestInitBehindProxy(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM, err := selfcert.Generate([]string{"vpn.example.com"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "my.crt"), filepath.Join(dir, "my.key")
	os.WriteFile(cert, certPEM, 0o600)
	os.WriteFile(key, keyPEM, 0o600)

	if out, err := answer(dir, "1", "4", "2001:db8::1", "", "2", cert, cert, key, "", "", "2", "2", "bad", "9.9.9.9", "fd00:9::/64"); err != nil {
		t.Fatal(err, out)
	}
	c, err := config.Parse(strings.NewReader(read(t, dir, "server.conf")))
	if err != nil {
		t.Fatal(err)
	}
	if c.H2 || !c.H3 || c.Listen != ":443" || c.ProxyListen != "127.0.0.1:8080" || c.Cert != cert || c.Key != key || len(c.Peers) != 2 || !c.NAT || c.Peers[1].AllowedIPs[1].String() != "fd00:9::3/128" {
		t.Errorf("%+v", c)
	}
	c, err = config.Parse(strings.NewReader(read(t, dir, "client2.conf")))
	if err != nil {
		t.Fatal(err)
	}
	if e := c.Peers[0].Endpoint; !strings.HasPrefix(e, "https://[2001:db8::1]/") || c.CertSHA256 == "" || len(c.DNS) != 1 || len(c.Peers[0].AllowedIPs) != 2 || len(c.Addresses) != 2 || c.Addresses[0].String() != "10.9.0.3/24" || c.Addresses[1].String() != "fd00:9::3/64" {
		t.Errorf("%+v", c)
	}

	// Only behind a proxy, there is no certificate to ask for.
	dir = t.TempDir()
	if out, err := answer(dir, "1", "5", "vpn.example.com", "", "", "", "", ""); err != nil || !strings.Contains(out, "proxy_pass http://127.0.0.1:8080;") {
		t.Fatal(err, out)
	}
	if s := read(t, dir, "server.conf"); strings.Contains(s, "\nListen") || strings.Contains(s, "Cert") {
		t.Error(s)
	}
}

func TestInitClient(t *testing.T) {
	dir := t.TempDir()
	_, pub := newKeyPair()
	args := []string{"2", "2", "http://x", "h2://vpn.example.com/p", "a#b", "tok", "", "short", pub, "", "", "10.9.0.7/24", ""}
	out, err := answer(dir, args...)
	if err != nil {
		t.Fatal(err, out)
	}
	first := read(t, dir, "client.conf")
	c, err := config.Parse(strings.NewReader(first))
	if err != nil {
		t.Fatal(err)
	}
	if c.Token != "tok" || c.CertSHA256 != "" || c.Peers[0].AllowedIPs[0].String() != "10.9.0.0/24" || !strings.Contains(out, "AllowedIPs = 10.9.0.7/32") {
		t.Errorf("%+v\n%s", c, out)
	}

	// Existing files survive anything but a yes, and an early end of the input.
	if _, err := answer(dir, append(args, "")...); err == nil || read(t, dir, "client.conf") != first {
		t.Error("overwrote without a yes")
	}
	empty := t.TempDir()
	for n := range args {
		if _, err := answer(empty, args[:n]...); err == nil {
			t.Errorf("no error after %d answers", n)
		}
	}
	if _, err := answer(empty, "1", "1", "x.example"); err == nil {
		t.Error("no error for an unfinished server")
	}
	if e, _ := os.ReadDir(empty); len(e) != 0 {
		t.Error("wrote files after an error")
	}
	if _, err := answer(dir, append(args, "y")...); err != nil || read(t, dir, "client.conf") == first {
		t.Error("did not overwrite after a yes", err)
	}

	// With the keys that the server already knows.
	dir = t.TempDir()
	priv, mine := newKeyPair()
	psk, _ := newKeyPair()
	out, err = answer(dir, "2", "2", "wss://vpn.example.com/p", "", "", pub, "short", psk, "short", priv, "10.9.0.7", "10.9.0.7/24, fd00::7/64", "")
	if err != nil || !strings.Contains(out, mine) || strings.Contains(out, "[Peer]") {
		t.Fatal(err, out)
	}
	s := read(t, dir, "client.conf")
	if c, err := config.Parse(strings.NewReader(s)); err != nil || len(c.Addresses) != 2 || len(c.Peers[0].AllowedIPs) != 2 || c.Peers[0].PresharedKey == "" || !strings.Contains(s, "PrivateKey = "+priv+"\n") {
		t.Error(err, s)
	}
}

func TestImportClient(t *testing.T) {
	server := t.TempDir()
	if out, err := answer(server, "1", "5", "vpn.example.com", "", "", "", "2", ""); err != nil {
		t.Fatal(err, out)
	}
	conf1, conf2 := filepath.Join(server, "client1.conf"), filepath.Join(server, "client2.conf")
	want := read(t, server, "client2.conf")

	// By path, after some that cannot be used. The result does not depend on how
	// the file was transferred.
	os.WriteFile(conf2, []byte("\ufeff"+strings.ReplaceAll(want, "\n", "\r\n")), 0o600)
	dir := filepath.Join(t.TempDir(), "new")
	out, err := answer(dir, "2", "1", "", filepath.Join(server, "none.conf"), server, filepath.Join(server, "server.conf"), `"`+conf2+`"`)
	if err != nil || strings.Count(out, "无效") != 4 || read(t, dir, "client.conf") != want {
		t.Fatal(err, out)
	}
	// The file in use is not a source.
	if _, err := answer(dir, "2", "1", filepath.Join(dir, "client.conf")); err == nil {
		t.Error("imported a file onto itself")
	}

	// From the list, which has only usable files.
	os.WriteFile(filepath.Join(server, "client0.conf"), []byte("[Interface]\n"), 0o600)
	pick := func(dir string, lines ...string) (string, error) {
		var out strings.Builder
		w := &wizard{in: bufio.NewReader(strings.NewReader(strings.Join(lines, "\n") + "\n")), out: &out, dir: dir, files: map[string]string{}, search: []string{server, server}}
		err := w.run()
		return out.String(), err
	}
	dir = t.TempDir()
	out, err = pick(dir, "2", "1", "2")
	if err != nil || read(t, dir, "client.conf") != want || !strings.Contains(out, "1) "+conf1) || !strings.Contains(out, "3) 其他文件") {
		t.Fatal(err, out)
	}
	if out, err := pick(dir, "2", "1", "3", conf1, "y"); err != nil || read(t, dir, "client.conf") != read(t, server, "client1.conf") {
		t.Error(err, out)
	}
}
