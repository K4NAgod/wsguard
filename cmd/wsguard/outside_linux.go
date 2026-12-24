package main

import (
	"context"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// outsideTunnel marks sockets; routeAround makes marked packets use the main
// routing table.
func outsideTunnel(tun.Device) *outside {
	o := newOutside(func(_ netip.Addr, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(fd uintptr) {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, routeMark)
		}); e != nil {
			return e
		}
		return err
	})
	// Name lookups too, or a lost connection could never be restored.
	o.resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return o.dialer().DialContext(ctx, network, address)
	}}
	return o
}
