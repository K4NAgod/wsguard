package main

import (
	"fmt"
	"net/netip"
)

func configureInterface(name string, mtu int, addrs, routes []netip.Prefix) error {
	families := map[string]bool{}
	for _, a := range addrs {
		f := family(a)
		families[f] = true
		if err := command("netsh", "interface", f, "add", "address", name, a.String(), "store=active"); err != nil {
			return err
		}
	}
	for f := range families {
		if err := command("netsh", "interface", f, "set", "subinterface", name, fmt.Sprintf("mtu=%d", mtu), "store=active"); err != nil {
			return err
		}
	}
	for _, r := range routes {
		if err := command("netsh", "interface", family(r), "add", "route", r.String(), name, "store=active"); err != nil {
			return err
		}
	}
	return nil
}

func family(p netip.Prefix) string {
	if p.Addr().Is4() {
		return "ipv4"
	}
	return "ipv6"
}
