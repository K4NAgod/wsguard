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
*" -I "*) echo x >"` + state + `/$(echo "${0##*/} $*" | sed 's/ -I / /' | tr -c 'A-Za-z0-9\n' _)" ;;
*" -D "*) rm "` + state + `/$(echo "${0##*/} $*" | sed 's/ -D / /' | tr -c 'A-Za-z0-9\n' _)" 2>/dev/null ;;
esac
`
	for _, n := range []string{"ip", "iptables", "ip6tables"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return func() string { b, _ := os.ReadFile(filepath.Join(dir, "log")); return string(b) }, state
}

func fakeProc(t *testing.T) {
	old := procNet
	t.Cleanup(func() { procNet = old })
	procNet = t.TempDir() + "/"
	if err := os.MkdirAll(procNet+"ipv4/conf/all", 0o755); err != nil {
		t.Fatal(err)
	}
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
	fakeProc(t)
	os.WriteFile(state+"/29543.stale", nil, 0o600) // from a crash
	p := netip.MustParsePrefix
	cfg := &config.Config{Addresses: []netip.Prefix{p("10.9.0.2/24")}, DirectUDPPorts: []config.PortRange{{First: 53, Last: 53}, {First: 5000, Last: 5010}}}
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
		"ip -4 rule add pref 29540 iif lo ipproto udp sport 53 lookup main",
		"ip -4 rule add pref 29540 iif lo ipproto udp sport 5000-5010 lookup main",
		"iptables -w -t mangle -I PREROUTING ! -i tun9 -m conntrack --ctdir ORIGINAL -m addrtype --dst-type LOCAL -j MARK --set-mark 29543",
		"iptables -w -t mangle -I PREROUTING ! -i tun9 -m conntrack --ctstate DNAT --ctdir REPLY -m conntrack ! --ctorigdst 10.9.0.2 -j MARK --set-mark 29543",
		"ip6tables -w -t mangle -I PREROUTING ! -i tun9 -m conntrack --ctstate DNAT --ctdir REPLY -j MARK --set-mark 29543",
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
	if b, _ := os.ReadFile(procNet + "ipv4/conf/all/src_valid_mark"); string(b) != "1" {
		t.Error("src_valid_mark not set")
	}
	undo()
	if n := left(t, state); n != 0 {
		t.Errorf("%d rules left:\n%s", n, log())
	}
}

func TestNAT(t *testing.T) {
	log, state := fakeTools(t)
	fakeProc(t)
	// eth0 gets its default route from advertisements; eth1 is already a router.
	values := map[string]string{
		"ipv4/ip_forward": "0", "ipv6/conf/all/forwarding": "0", "ipv6/conf/all/accept_ra": "1",
		"ipv6/conf/eth0/forwarding": "0", "ipv6/conf/eth0/accept_ra": "1",
		"ipv6/conf/eth1/forwarding": "1", "ipv6/conf/eth1/accept_ra": "1",
		"ipv6/conf/eth2/forwarding": "0", "ipv6/conf/eth2/accept_ra": "0",
	}
	for f, v := range values {
		os.MkdirAll(filepath.Dir(procNet+f), 0o755)
		os.WriteFile(procNet+f, []byte(v+"\n"), 0o600)
	}
	p := netip.MustParsePrefix
	stop, err := enableNAT("tun9", []netip.Prefix{p("10.9.0.1/24"), p("fd00:9::1/64")})
	if err != nil {
		t.Fatal(err)
	}
	values["ipv4/ip_forward"], values["ipv6/conf/all/forwarding"], values["ipv6/conf/eth0/accept_ra"] = "1", "1", "2"
	for f, v := range values {
		if b, _ := os.ReadFile(procNet + f); strings.TrimSpace(string(b)) != v {
			t.Errorf("%s = %q, want %s", f, b, v)
		}
	}
	if n := left(t, state); n != 6 {
		t.Errorf("%d rules:\n%s", n, log())
	}
	for _, want := range []string{
		"iptables -w -t nat -I POSTROUTING -s 10.9.0.0/24 ! -o tun9 -j MASQUERADE",
		"ip6tables -w -t nat -I POSTROUTING -s fd00:9::/64 ! -o tun9 -j MASQUERADE",
	} {
		if !strings.Contains(log(), want) {
			t.Errorf("%q missing in\n%s", want, log())
		}
	}
	stop()
	if n := left(t, state); n != 0 {
		t.Errorf("%d rules left:\n%s", n, log())
	}
}
