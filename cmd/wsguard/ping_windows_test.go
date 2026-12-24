package main

import (
	"net/netip"
	"os/exec"
	"testing"
)

func TestPing(t *testing.T) {
	addrs := []string{"127.0.0.1"}
	if exec.Command("ping", "-6", "-n", "1", "::1").Run() == nil {
		addrs = append(addrs, "::1")
	} else {
		t.Log("IPv6 pings do not work on this machine")
	}
	for _, n := range []int{0, 32, 1400} {
		for _, a := range addrs {
			if !ping(netip.MustParseAddr(a), make([]byte, n)) {
				t.Errorf("no reply from %s to %d bytes", a, n)
			}
		}
	}
	if ping(netip.MustParseAddr("240.0.0.1"), nil) {
		t.Error("reply from an address that cannot exist")
	}
}
