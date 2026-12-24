package main

import (
	"errors"
	"fmt"
	"log"
	"net/netip"

	"github.com/K4NAgod/wsguard/internal/config"
)

// configureInterface needs no undo: Windows drops all of this with the interface.
func configureInterface(name string, cfg *config.Config, direct, around []netip.Prefix) (undo func(), err error) {
	undo = func() {}
	if cfg.NAT {
		return undo, errors.New("NAT is only implemented for Linux")
	}
	families := map[string]bool{}
	for _, a := range cfg.Addresses {
		f := family(a.Addr())
		families[f] = true
		if err := command("netsh", "interface", f, "add", "address", name, a.String(), "store=active"); err != nil {
			return undo, err
		}
	}
	for f := range families {
		if err := command("netsh", "interface", f, "set", "subinterface", name, fmt.Sprintf("mtu=%d", cfg.MTU), "store=active"); err != nil {
			return undo, err
		}
	}
	for _, r := range append(direct, around...) {
		f := family(r.Addr())
		args := []string{"interface", f, "add", "route", r.String(), name, "store=active"}
		if r.Bits() == 0 {
			// Windows adds both metrics up; the lowest default route wins.
			if err := command("netsh", "interface", f, "set", "interface", name, "metric=1", "store=active"); err != nil {
				return undo, err
			}
			args = append(args, "metric=0")
		}
		if err := command("netsh", args...); err != nil {
			if families[f] {
				return undo, err
			}
			log.Printf("warning: %v", err) // IPv6 is probably disabled
		}
	}
	first := map[string]bool{}
	for _, s := range cfg.DNS {
		f := family(s)
		args := []string{"interface", f, "add", "dnsservers", "name=" + name, "address=" + s.String(), "validate=no"}
		if !first[f] {
			first[f] = true
			args = []string{"interface", f, "set", "dnsservers", "name=" + name, "source=static", "address=" + s.String(), "register=none", "validate=no"}
		}
		if err := command("netsh", args...); err != nil {
			log.Printf("warning: DNS not set, name lookups may bypass the tunnel: %v", err)
		}
	}
	return undo, nil
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "ipv4"
	}
	return "ipv6"
}
