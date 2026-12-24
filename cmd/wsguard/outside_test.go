package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func TestOutside(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())

	var prepared []netip.Addr
	o := newOutside(func(a netip.Addr, _ syscall.RawConn) error {
		prepared = append(prepared, a)
		if !a.Is4() {
			return errors.New("no route")
		}
		return nil
	})
	// The name server is gone, the first address fails, the second works.
	o.resolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("down")
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := o.dialTCP(ctx, "tcp", "vpn.invalid:"+port); err == nil {
		t.Fatal("dialed an unknown host")
	}
	o.known["vpn.invalid"] = []netip.Addr{netip.IPv6Loopback(), netip.MustParseAddr("127.0.0.1")}
	c, err := o.dialTCP(ctx, "tcp", "vpn.invalid:"+port)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if len(prepared) != 2 || prepared[1].String() != "127.0.0.1" {
		t.Errorf("prepared sockets for %v", prepared)
	}
	pc, err := o.listenUDP(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	pc.Close()
}
