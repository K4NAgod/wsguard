package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/K4NAgod/wsguard/internal/config"
	"golang.zx2c4.com/wireguard/tun"
)

// withNAT is for systems where configureInterface does not set up NAT.
func withNAT(dev tun.Device, _ *config.Config) (tun.Device, error) { return dev, nil }

func configureInterface(name string, cfg *config.Config, direct, around []netip.Prefix) (undo func(), err error) {
	var undos []func()
	undo = func() {
		for i := len(undos) - 1; i >= 0; i-- {
			undos[i]()
		}
	}
	var addrs []netip.Prefix
	for i, a := range cfg.Addresses {
		if err := command("ip", "address", "add", a.String(), "dev", name); err != nil {
			if a.Addr().Is4() || i == 0 {
				return undo, err
			}
			log.Printf("warning: the tunnel has no IPv6: %v", err) // it is probably disabled
			continue
		}
		addrs = append(addrs, a)
	}
	if err := command("ip", "link", "set", name, "up"); err != nil {
		return undo, err
	}
	for _, r := range direct {
		if !hasFamily(addrs, r.Addr()) && hasFamily(cfg.Addresses, r.Addr()) {
			continue // warned above
		}
		if err := command("ip", "route", "add", r.String(), "dev", name); err != nil {
			return undo, err
		}
	}
	if len(around) > 0 {
		stop, err := routeAround(name, addrs, around, cfg.DirectUDPPorts)
		undos = append(undos, stop)
		if err != nil {
			return undo, err
		}
	}
	if cfg.NAT {
		stop, err := enableNAT(name, addrs)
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

func hasFamily(prefixes []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Addr().Is4() == a.Is4() })
}

// Policy routing for prefixes that contain the server. The rules, in order:
//
//	from <address of another interface>    main table: replies to connections that
//	                                       came in from outside, such as SSH
//	from <DirectUDPPorts>                  main table: such replies without an address
//	marked                                 main table: the tunnel's own packets, and
//	                                       replies from behind port forwardings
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

func routeAround(name string, addrs, around []netip.Prefix, udpPorts []config.PortRange) (stop func(), err error) {
	table := strconv.Itoa(routeMark)
	var families []string
	for _, f := range []string{"-4", "-6"} {
		is := func(p netip.Prefix) bool { return p.Addr().Is4() == (f == "-4") }
		own := slices.ContainsFunc(addrs, is)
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

	var undos []func()
	stop = func() {
		for _, f := range families {
			clearRules(f)
		}
		for _, u := range undos {
			u()
		}
	}
	if err != nil {
		return stop, err
	}
	s := sources{tunnel: name, have: map[netip.Addr]bool{}}
	s.update(families)
	for _, f := range families {
		for _, p := range udpPorts {
			if e := command("ip", f, "rule", "add", "pref", strconv.Itoa(prefFrom), "iif", "lo", "ipproto", "udp", "sport", p.String(), "lookup", "main"); e != nil {
				log.Printf("warning: DirectUDPPorts %s: %v", p, e)
			}
		}
		u, e := markForwarded(f, name, addrs)
		undos = append(undos, u)
		if e != nil {
			log.Printf("warning: connections from outside to containers and other forwarded ports will fail: %v", e)
		}
	}
	// Last, when all exceptions are in place.
	for _, f := range families {
		if e := command("ip", f, "rule", "add", "pref", strconv.Itoa(prefTunnel), "lookup", table); e != nil {
			if f == "-4" {
				return stop, e
			}
			log.Printf("warning: %v", e)
		}
	}
	done, finished := make(chan struct{}), make(chan struct{})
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
	clean := stop
	return func() {
		close(done)
		<-finished
		clean()
	}, nil
}

// markForwarded marks both directions of connections that came in from outside and
// are forwarded with a changed destination, such as to a container's published
// port. The replies have the container's address, so no routing rule can tell them
// from connections that the container opens itself.
func markForwarded(family, name string, addrs []netip.Prefix) (stop func(), err error) {
	mark := strconv.Itoa(routeMark)
	if family == "-4" {
		// The kernel's strict reverse path filter drops a packet if a reply to it would
		// leave another way. It asks without the mark by default. Not undone at the
		// end: other programs may have come to rely on it.
		if err := os.WriteFile(procNet+"ipv4/conf/all/src_valid_mark", []byte("1"), 0); err != nil {
			log.Printf("warning: %v", err)
		}
	}
	// The destination has not been changed yet when a connection's first packet gets
	// here, so take all that are for this machine; the others do not mind.
	in := []string{"mangle", "PREROUTING", "!", "-i", name, "-m", "conntrack", "--ctdir", "ORIGINAL", "-m", "addrtype", "--dst-type", "LOCAL"}
	reply := []string{"mangle", "PREROUTING", "!", "-i", name, "-m", "conntrack", "--ctstate", "DNAT", "--ctdir", "REPLY"}
	nft := fmt.Sprintf("iifname != %q ct status dnat ct direction reply ", name)
	for _, a := range addrs {
		if a.Addr().Is4() != (family == "-4") {
			continue
		}
		// Connections that came through the tunnel go back there.
		reply = append(reply, "-m", "conntrack", "!", "--ctorigdst", a.Addr().String())
		nft += fmt.Sprintf("ct original %s daddr != %s ", nftFamily(family), a.Addr())
	}
	set := "meta mark set " + mark
	return filterRules(family, "wsguard_reply",
		[][]string{append(in, "-j", "MARK", "--set-mark", mark), append(reply, "-j", "MARK", "--set-mark", mark)},
		fmt.Sprintf("type filter hook prerouting priority -150;\n  iifname != %q ct direction original fib daddr type local %s\n  %s%s", name, set, nft, set))
}

func nftFamily(family string) string {
	if family == "-4" {
		return "ip"
	}
	return "ip6"
}

// filterRules inserts rules, given as table, chain and the rest, with iptables or
// ip6tables. Without that command it makes an nftables table with one chain.
func filterRules(family, table string, rules [][]string, chain string) (stop func(), err error) {
	tool := map[string]string{"-4": "iptables", "-6": "ip6tables"}[family]
	if _, err := exec.LookPath(tool); err != nil {
		stop = func() { command("nft", "delete", "table", nftFamily(family), table) }
		stop() // left over from a crash
		if err := commandInput(fmt.Sprintf("table %s %s {\n chain c {\n  %s\n }\n}\n", nftFamily(family), table, chain), "nft", "-f", "-"); err != nil {
			return stop, fmt.Errorf("this needs %s or nft: %w", tool, err)
		}
		return stop, nil
	}
	run := func(verb string, r []string) error {
		return command(tool, append([]string{"-w", "-t", r[0], verb}, r[1:]...)...)
	}
	stop = func() {
		for _, r := range rules {
			for run("-D", r) == nil {
			}
		}
	}
	stop() // left over from a crash
	for _, r := range rules {
		if err := run("-I", r); err != nil {
			return stop, err
		}
	}
	return stop, nil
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

var procNet = "/proc/sys/net/" // changed by tests

// enableNAT lets clients reach the internet with this machine's addresses.
func enableNAT(name string, addrs []netip.Prefix) (stop func(), err error) {
	var undos []func()
	stop = func() {
		for _, u := range undos {
			u()
		}
	}
	for _, f := range []string{"-4", "-6"} {
		var subnets []string
		for _, a := range addrs {
			if a.Addr().Is4() == (f == "-4") {
				subnets = append(subnets, a.Masked().String())
			}
		}
		if len(subnets) == 0 {
			continue
		}
		e := enableForwarding(f)
		if e == nil {
			// Inserted at the top, because many systems reject all forwarding at the end.
			rules := [][]string{
				{"filter", "FORWARD", "-i", name, "-j", "ACCEPT"},
				{"filter", "FORWARD", "-o", name, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
			}
			for _, s := range subnets {
				rules = append(rules, []string{"nat", "POSTROUTING", "-s", s, "!", "-o", name, "-j", "MASQUERADE"})
			}
			var u func()
			u, e = filterRules(f, "wsguard_nat", rules, fmt.Sprintf("type nat hook postrouting priority 100; %s saddr { %s } oifname != %q masquerade",
				nftFamily(f), strings.Join(subnets, ", "), name))
			undos = append(undos, u)
		}
		if e == nil {
			continue
		}
		if f == "-4" {
			return stop, fmt.Errorf("NAT: %w", e)
		}
		log.Printf("warning: no NAT for IPv6: %v", e)
	}
	return stop, nil
}

// enableForwarding is not undone at the end: other programs may have come to rely
// on it.
func enableForwarding(family string) error {
	read := func(name string) string { b, _ := os.ReadFile(name); return strings.TrimSpace(string(b)) }
	forward := procNet + "ipv4/ip_forward"
	if family == "-6" {
		forward = procNet + "ipv6/conf/all/forwarding"
	}
	if read(forward) == "1" {
		return nil
	}
	if family == "-6" {
		// Forwarding makes an interface with accept_ra=1 ignore router advertisements
		// and forget its default route; 2 means to accept them nevertheless.
		files, _ := filepath.Glob(procNet + "ipv6/conf/*/accept_ra")
		for _, f := range files {
			switch filepath.Base(filepath.Dir(f)) {
			case "all", "default", "lo":
				continue
			}
			if read(f) != "1" || read(filepath.Join(filepath.Dir(f), "forwarding")) == "1" {
				continue
			}
			if err := os.WriteFile(f, []byte("2"), 0); err != nil {
				return fmt.Errorf("keep the IPv6 default route: %w", err)
			}
		}
	}
	if err := os.WriteFile(forward, []byte("1"), 0); err != nil {
		return fmt.Errorf("enable IP forwarding: %w", err)
	}
	return nil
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
