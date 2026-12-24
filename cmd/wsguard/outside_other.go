//go:build !windows && !linux

package main

import (
	"net/netip"
	"syscall"

	"golang.zx2c4.com/wireguard/tun"
)

func outsideTunnel(tun.Device) *outside {
	return newOutside(func(netip.Addr, syscall.RawConn) error { return nil })
}
