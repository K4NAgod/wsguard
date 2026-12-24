package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/K4NAgod/wsguard/internal/config"
)

func configureInterface(name string, cfg *config.Config, direct, around []netip.Prefix) (undo func(), err error) {
	var undos []func()
	undo = func() {
		for i := len(undos) - 1; i >= 0; i-- {
			undos[i]()
		}
	}
	for _, a := range cfg.Addresses {
		if err := command("ip", "address", "add", a.String(), "dev", name); err != nil {
			return undo, err
		}
	}
	if err := command("ip", "link", "set", name, "up"); err != nil {
		return undo, err
	}
	for _, r := range direct {
		if err := command("ip", "route", "add", r.String(), "dev", name); err != nil {
			return undo, err
		}
	}
	if len(around) > 0 {
		stop, err := routeAround(name, cfg.Addresses, around)
		undos = append(undos, stop)
		if err != nil {
			return undo, err
		}
	}
	if cfg.NAT {
		stop, err := enableNAT(name, cfg.Addresses)
		undos = append(undos, stop)
		if err != nil {
			return undo, err
		}
	}
	if len(cfg.DNS) > 0 {
		undos = append(undos, setDNS(name, cfg.DNS))
	}
	return undo, nil
}

// Policy routing for prefixes that contain the server. The rules, in order:
//
//	from <address of another interface>    main table: replies to connections that
//	                                       came in from outside, such as SSH
//	marked                                 main table: the tunnel's own packets
//	everything                             main table, but not its default route
//	everything                             our table, which leads into the tunnel
//
// The first also satisfies strict reverse path filtering for the tunnel's packets.
const (
	routeMark = 29543 // also the number of our table

	prefFrom   = 29540
	prefMark   = 29541
	prefMain   = 29542
	prefTunnel = 29543
)

func routeAround(name string, addrs, around []netip.Prefix) (stop func(), err error) {
	table := strconv.Itoa(routeMark)
	var families []string
	for _, f := range []string{"-4", "-6"} {
		is := func(p netip.Prefix) bool { return p.Addr().Is4() == (f == "-4") }
		own := false
		for _, a := range addrs {
			own = own || is(a)
		}
		var cmds [][]string
		for _, r := range around {
			if !is(r) {
				continue
			}
			if own {
				cmds = append(cmds, []string{"route", "add", r.String(), "dev", name, "table", table})
			} else {
				// Without an address nothing can come back. Refuse at once, so
				// that programs use the other family, and nothing leaks.
				cmds = append(cmds, []string{"route", "add", "unreachable", r.String(), "table", table})
			}
		}
		if len(cmds) == 0 {
			continue
		}
		clearRules(f) // left over from a crash
		families = append(families, f)
		cmds = append(cmds,
			[]string{"rule", "add", "pref", strconv.Itoa(prefMark), "fwmark", table, "lookup", "main"},
			[]string{"rule", "add", "pref", strconv.Itoa(prefMain), "lookup", "main", "suppress_prefixlength", "0"},
		)
		for _, c := range cmds {
			if e := command("ip", append([]string{f}, c...)...); e != nil {
				if own {
					err = errors.Join(err, e)
				} else {
					log.Printf("warning: %v", e) // IPv6 is probably disabled
				}
			}
		}
	}

	done := make(chan struct{})
	stop = func() {
		close(done)
		for _, f := range families {
			clearRules(f)
		}
	}
	if err != nil {
		return stop, err
	}
	s := sources{tunnel: name, have: map[netip.Addr]bool{}}
	s.update(families)
	// Last, when all exceptions are in place.
	for _, f := range families {
		if e := command("ip", f, "rule", "add", "pref", strconv.Itoa(prefTunnel), "lookup", table); e != nil {
			if f == "-4" {
				return stop, e
			}
			log.Printf("warning: %v", e)
		}
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				s.update(families)
			}
		}
	}()
	return func() {
		close(done)
		<-finished
		for _, f := range families {
			clearRules(f)
		}
	}, nil
}

func clearRules(family string) {
	for pref := prefFrom; pref <= prefTunnel; pref++ {
		for command("ip", family, "rule", "del", "pref", strconv.Itoa(pref)) == nil {
		}
	}
	command("ip", family, "route", "flush", "table", strconv.Itoa(routeMark))
}

// sources keeps one rule for each address of the other interfaces.
type sources struct {
	tunnel string
	have   map[netip.Addr]bool
}

func (s *sources) update(families []string) {
	want := map[netip.Addr]bool{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, i := range ifaces {
		if i.Name == s.tunnel || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().IsGlobalUnicast() {
				want[p.Addr()] = true
			}
		}
	}
	change := func(verb string, a netip.Addr) {
		for _, f := range families {
			if a.Is4() == (f == "-4") {
				if err := command("ip", f, "rule", verb, "pref", strconv.Itoa(prefFrom), "from", a.String(), "lookup", "main"); err != nil {
					log.Printf("warning: %v", err)
				}
			}
		}
	}
	for a := range want {
		if !s.have[a] {
			change("add", a)
		}
	}
	for a := range s.have {
		if !want[a] {
			change("del", a)
		}
	}
	s.have = want
}

// enableNAT lets clients reach the internet with this machine's address.
func enableNAT(name string, addrs []netip.Prefix) (stop func(), err error) {
	stop = func() {}
	var subnets []string
	for _, a := range addrs {
		if a.Addr().Is4() {
			subnets = append(subnets, a.Masked().String())
		} else {
			log.Printf("warning: NAT covers IPv4 only, not %s", a)
		}
	}
	if len(subnets) == 0 {
		return stop, nil
	}
	const forward = "/proc/sys/net/ipv4/ip_forward"
	if b, err := os.ReadFile(forward); err != nil || strings.TrimSpace(string(b)) != "1" {
		// Not undone at the end: other programs may have come to rely on it.
		if err := os.WriteFile(forward, []byte("1"), 0); err != nil {
			return stop, fmt.Errorf("enable IP forwarding: %w", err)
		}
	}

	if _, err := exec.LookPath("iptables"); err != nil {
		table := "wsguard_nat"
		stop = func() { command("nft", "delete", "table", "ip", table) }
		stop() // left over from a crash
		err := commandInput(fmt.Sprintf("table ip %s {\n chain post {\n  type nat hook postrouting priority 100;\n  ip saddr { %s } oifname != \"%s\" masquerade\n }\n}\n",
			table, strings.Join(subnets, ", "), name), "nft", "-f", "-")
		if err != nil {
			return stop, fmt.Errorf("NAT needs iptables or nft: %w", err)
		}
		return stop, nil
	}
	// Inserted at the top, because many systems reject all forwarding at the end.
	rules := [][]string{
		{"filter", "FORWARD", "-i", name, "-j", "ACCEPT"},
		{"filter", "FORWARD", "-o", name, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}
	for _, s := range subnets {
		rules = append(rules, []string{"nat", "POSTROUTING", "-s", s, "!", "-o", name, "-j", "MASQUERADE"})
	}
	iptables := func(verb string, r []string) error {
		return command("iptables", append([]string{"-w", "-t", r[0], verb}, r[1:]...)...)
	}
	stop = func() {
		for _, r := range rules {
			for iptables("-D", r) == nil {
			}
		}
	}
	stop() // left over from a crash
	for _, r := range rules {
		if err := iptables("-I", r); err != nil {
			return stop, err
		}
	}
	return stop, nil
}

// setDNS makes the system use the given name servers, if it has a tool for that.
func setDNS(name string, servers []netip.Addr) (undo func()) {
	undo = func() {}
	var list []string
	for _, s := range servers {
		list = append(list, s.String())
	}
	var err error
	if _, e := os.Stat("/run/systemd/resolve"); e == nil && command("resolvectl", "status") == nil {
		// systemd-resolved forgets this together with the interface.
		err = errors.Join(
			command("resolvectl", append([]string{"dns", name}, list...)...),
			command("resolvectl", "domain", name, "~."))
	} else if _, e := exec.LookPath("resolvconf"); e == nil {
		undo = func() { command("resolvconf", "-d", name, "-f") }
		err = commandInput("nameserver "+strings.Join(list, "\nnameserver ")+"\n", "resolvconf", "-a", name, "-m", "0", "-x")
	} else {
		err = errors.New("neither systemd-resolved nor resolvconf is available")
	}
	if err != nil {
		log.Printf("warning: DNS not set, name lookups may bypass the tunnel: %v", err)
	}
	return undo
}
