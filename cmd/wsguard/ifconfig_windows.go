package main

import (
	"fmt"
	"log"
	"net/netip"

	"github.com/K4NAgod/wsguard/internal/config"
	"github.com/K4NAgod/wsguard/internal/usernat"
	"golang.zx2c4.com/wireguard/tun"
)

// withNAT gives clients access to the internet from within this process. Windows
// allows only one NAT network for each machine, which Hyper-V or Docker may need.
func withNAT(dev tun.Device, cfg *config.Config) (tun.Device, error) {
	inside := cfg.Addresses
	for _, p := range cfg.Peers {
		inside = append(inside, p.AllowedIPs...)
	}
	return usernat.New(dev, usernat.Options{Tunnel: inside, Ping: ping})
}

// configureInterface needs no undo: Windows drops all of this with the interface.
func configureInterface(name string, cfg *config.Config, direct, around []netip.Prefix) (undo func(), err error) {
	undo = func() {}
	if len(cfg.DirectUDPPorts) > 0 {
		log.Print("warning: DirectUDPPorts only works on Linux")
	}
	families := map[string]bool{}
	for i, a := range cfg.Addresses {
		f := family(a.Addr())
		if err := command("netsh", "interface", f, "add", "address", name, a.String(), "store=active"); err != nil {
			if a.Addr().Is4() || i == 0 {
				return undo, err
			}
			log.Printf("warning: the tunnel has no IPv6: %v", err) // it is probably disabled
			continue
		}
		families[f] = true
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
