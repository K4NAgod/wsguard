package main

import "net/netip"

func configureInterface(name string, _ int, addrs, routes []netip.Prefix) error {
	for _, a := range addrs {
		if err := command("ip", "address", "add", a.String(), "dev", name); err != nil {
			return err
		}
	}
	if err := command("ip", "link", "set", name, "up"); err != nil {
		return err
	}
	for _, r := range routes {
		if err := command("ip", "route", "add", r.String(), "dev", name); err != nil {
			return err
		}
	}
	return nil
}
