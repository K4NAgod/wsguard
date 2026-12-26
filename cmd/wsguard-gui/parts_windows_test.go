package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/internal/config"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func TestStore(t *testing.T) {
	s := store(t.TempDir())
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.write("", "a", testConfig))
	must(s.write("", "b", testConfig))
	for _, bad := range []struct{ old, name, text string }{
		{"", "a", testConfig},     // would replace another tunnel
		{"b", "A", testConfig},    // the same on Windows
		{"", "../c", testConfig},  // outside
		{"", "nul", testConfig},   // a device
		{"", "隧道", testConfig},    // not for an interface
		{"a", "a", "[Interface]"}, // incomplete
	} {
		if err := s.write(bad.old, bad.name, bad.text); err == nil {
			t.Errorf("wrote %q as %q", bad.old, bad.name)
		}
	}
	must(s.write("b", "c", testConfig))
	must(s.write("a", "A", testConfig+"# new\n"))
	if names, err := s.list(); err != nil || !slices.Equal(names, []string{"A", "c"}) {
		t.Fatalf("list: %q %v", names, err)
	}
	if text, err := s.read("a"); err != nil || text != testConfig+"# new\n" {
		t.Fatalf("read: %q %v", text, err)
	}
	if n := s.name(strings.ToUpper(s.path("c"))); n != "C" {
		t.Errorf("name of the same file: %q", n)
	}
	if n := s.name(`C:\other\c.conf`); n != "" {
		t.Errorf("name of another file: %q", n)
	}
	if names, err := store(filepath.Join(string(s), "none")).list(); err != nil || names != nil {
		t.Errorf("no directory: %q %v", names, err)
	}
}

// TestStats asks a real WireGuard device.
func TestStats(t *testing.T) {
	c, err := config.Parse(strings.NewReader(strings.ReplaceAll(testConfig, "Endpoint", "#")))
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	if err := dev.IpcSet(c.UAPI()); err != nil {
		t.Fatal(err)
	}
	here, there := net.Pipe()
	go dev.IpcHandle(there)
	s, err := readStats(here)
	here.Close()
	if err != nil {
		t.Fatal(err)
	}
	p := s.peers[c.Peers[0].PublicKey]
	if len(s.peers) != 1 || p == nil || !p.handshake.IsZero() || p.rx != 0 || p.tx != 0 {
		t.Fatalf("stats: %+v", s.peers)
	}

	here, there = net.Pipe()
	go func() {
		there.Read(make([]byte, 99))
		there.Write([]byte("public_key=aa\nlast_handshake_time_sec=100\ntx_bytes=5\nrx_bytes=7\npublic_key=bb\ntx_bytes=1\nerrno=0\n\n"))
	}()
	if s, err = readStats(here); err != nil {
		t.Fatal(err)
	}
	if a, b := *s.peers["aa"], *s.peers["bb"]; a != (peerStats{time.Unix(100, 0), 7, 5}) || b != (peerStats{tx: 1}) {
		t.Fatalf("stats: %+v %+v", a, b)
	}
}

func TestLogTail(t *testing.T) {
	name := filepath.Join(t.TempDir(), "log")
	l := logTail{name: name}
	check := func(text string, reset bool) {
		t.Helper()
		if got, r := l.next(); got != text || r != reset {
			t.Errorf("%q %v, want %q %v", got, r, text, reset)
		}
	}
	write := func(flag int, text string) {
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|flag, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		f.WriteString(text)
	}
	check("", false)
	write(os.O_APPEND, "one\ntw")
	check("one\r\n", false)
	check("", false)
	write(os.O_APPEND, "o\nthree\n")
	check("two\r\nthree\r\n", false)
	write(os.O_TRUNC, "new\n")
	check("new\r\n", true)
	write(os.O_APPEND, strings.Repeat("0123456789abcde\n", 20000)) // 320 KB
	if text, reset := l.next(); !reset || len(text) != 16383*17 || !strings.HasPrefix(text, "0123") {
		t.Errorf("long log: %d %v", len(text), reset)
	}
	write(os.O_TRUNC, "a\nb\n")
	if got := tail(name, 2); got != "b" {
		t.Errorf("tail: %q", got)
	}
}

func TestAdminOnly(t *testing.T) {
	system := filepath.Join(os.Getenv("SystemRoot"), "System32")
	for _, f := range []string{system, filepath.Join(system, "cmd.exe")} {
		if err := adminOnly(f); err != nil {
			t.Error(err)
		}
	}
	dir := t.TempDir()
	if adminOnly(dir) == nil {
		t.Error("the user's own directory passed")
	}
	// The permissions that the installer sets, with and without a hole.
	for _, c := range []struct {
		users string
		ok    bool
	}{{"RX", true}, {"M", false}, {"W", false}, {"D", false}} {
		d := filepath.Join(dir, c.users)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("icacls", d, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)"+c.users).CombinedOutput()
		if err != nil {
			t.Fatalf("%v %s", err, out)
		}
		if err := adminOnly(d); (err == nil) != c.ok {
			t.Errorf("users %s: %v", c.users, err)
		}
	}
}

func TestFormat(t *testing.T) {
	for n, want := range map[uint64]string{0: "0 B", 1023: "1023 B", 1536: "1.50 KiB", 5 << 30: "5.00 GiB", 3 << 50: "3072.00 TiB"} {
		if got := formatBytes(n); got != want {
			t.Errorf("%d: %s, want %s", n, got, want)
		}
	}
	for d, want := range map[time.Duration]string{0: "刚刚", 59 * time.Second: "59 秒前", 65 * time.Second: "1 分 5 秒前", 3700 * time.Second: "1 小时 1 分前", 50 * time.Hour: "2 天 2 小时前"} {
		if got := formatAgo(d); got != want {
			t.Errorf("%v: %s, want %s", d, got, want)
		}
	}
}
