package main

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The system's own choice must be ours too, and leaving that interface out must
// lead to another one or none.
func TestInterfaceFor(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "1.1.1.1", "::1"} {
		dst := netip.MustParseAddr(s)
		got, err := interfaceFor(dst, 0)
		if err != nil {
			t.Logf("%s: %v", s, err) // no network
			continue
		}
		var sa windows.Sockaddr = &windows.SockaddrInet4{Addr: [4]byte(dst.AsSlice()[:4])}
		if dst.Is6() {
			sa = &windows.SockaddrInet6{Addr: dst.As16()}
		}
		var want uint32
		if err := windows.GetBestInterfaceEx(sa, &want); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: interface %d, but Windows uses %d", s, got, want)
		}
		row := windows.MibIpInterfaceRow{Family: windows.AF_INET, InterfaceIndex: got}
		if dst.Is6() {
			row.Family = windows.AF_INET6
		}
		if err := windows.GetIpInterfaceEntry(&row); err != nil {
			t.Fatal(err)
		}
		if other, err := interfaceFor(dst, row.InterfaceLuid); err == nil && other == got {
			t.Errorf("%s: did not leave out interface %d", s, got)
		}
	}
}

// A socket bound to an interface must still connect.
func TestOutsideWindowsSocket(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	o := newOutside(func(dst netip.Addr, c syscall.RawConn) error { return bindInterface(dst, 0, c) })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := o.dialTCP(ctx, "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
