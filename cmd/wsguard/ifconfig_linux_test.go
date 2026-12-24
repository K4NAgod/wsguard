package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/K4NAgod/wsguard/internal/config"
)

// fakeTools replaces ip and iptables by scripts that log their arguments and
// keep added rules, one file for each, until they are deleted.
func fakeTools(t *testing.T) (log func() string, state string) {
	dir := t.TempDir()
	state = filepath.Join(dir, "state")
	os.Mkdir(state, 0o755)
	script := `#!/bin/sh
echo "${0##*/} $*" >>` + dir + `/log
case "$*" in
*" rule add "*) shift 4; echo x >"` + state + `/$1.$(echo "$*" | tr -c 'a-z0-9\n' _)" ;;
*" rule del "*) f=$(ls "` + state + `" | grep "^$5\." | head -n 1); [ -n "$f" ] && rm "` + state + `/$f" ;;
*" -I "*) echo x >"` + state + `/$(echo "$*" | sed 's/ -I / /' | tr -c 'A-Za-z0-9\n' _)" ;;
*" -D "*) rm "` + state + `/$(echo "$*" | sed 's/ -D / /' | tr -c 'A-Za-z0-9\n' _)" 2>/dev/null ;;
esac
`
	for _, n := range []string{"ip", "iptables"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return func() string { b, _ := os.ReadFile(filepath.Join(dir, "log")); return string(b) }, state
}

func left(t *testing.T, state string) int {
	t.Helper()
	e, err := os.ReadDir(state)
	if err != nil {
		t.Fatal(err)
	}
	return len(e)
}

func TestRouteAround(t *testing.T) {
	log, state := fakeTools(t)
	os.WriteFile(state+"/29543.stale", nil, 0o600) // from a crash
	p := netip.MustParsePrefix
	cfg := &config.Config{Addresses: []netip.Prefix{p("10.9.0.2/24")}}
	undo, err := configureInterface("tun9", cfg, []netip.Prefix{p("10.5.0.0/16")}, []netip.Prefix{p("0.0.0.0/0"), p("::/0")})
	if err != nil {
		t.Fatal(err)
	}
	s := log()
	at := -1
	for _, want := range []string{
		"ip address add 10.9.0.2/24 dev tun9",
		"ip route add 10.5.0.0/16 dev tun9\n",
		"ip -4 route add 0.0.0.0/0 dev tun9 table 29543",
		"ip -4 rule add pref 29541 fwmark 29543 lookup main",
		"ip -4 rule add pref 29542 lookup main suppress_prefixlength 0",
		"ip -6 route add unreachable ::/0 table 29543",
		"ip -4 rule add pref 29543 lookup 29543",
		"ip -6 rule add pref 29543 lookup 29543",
	} {
		i := strings.Index(s, want)
		if i <= at {
			t.Errorf("%q missing or out of order in\n%s", want, s)
		}
		at = i
	}
	if strings.LastIndex(s, " from ") > strings.Index(s, "pref 29543 lookup") {
		t.Errorf("the tunnel is used before replies are excepted:\n%s", s)
	}
	if _, err := os.Stat(state + "/29543.stale"); err == nil {
		t.Error("kept a rule from a crash")
	}
	undo()
	if n := left(t, state); n != 0 {
		t.Errorf("%d rules left:\n%s", n, log())
	}
}

func TestNAT(t *testing.T) {
	if b, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(string(b)) != "1" {
		t.Skip("would enable IP forwarding on this machine")
	}
	log, state := fakeTools(t)
	stop, err := enableNAT("tun9", []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")})
	if err != nil {
		t.Fatal(err)
	}
	if n := left(t, state); n != 3 || !strings.Contains(log(), "iptables -w -t nat -I POSTROUTING -s 10.9.0.0/24 ! -o tun9 -j MASQUERADE") {
		t.Errorf("%d rules:\n%s", n, log())
	}
	stop()
	if n := left(t, state); n != 0 {
		t.Errorf("%d rules left:\n%s", n, log())
	}
}
