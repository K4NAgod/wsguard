package main

import (
	"fmt"
	"math/bits"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
)

// outsideTunnel binds sockets to the interface that would reach their
// destination if the tunnel were not there. Every dial looks for it again, so a
// change of network needs no further care.
func outsideTunnel(dev tun.Device) *outside {
	luid := dev.(*tun.NativeTun).LUID()
	return newOutside(func(dst netip.Addr, c syscall.RawConn) error { return bindInterface(dst, luid, c) })
}

func bindInterface(dst netip.Addr, except uint64, c syscall.RawConn) error {
	index, err := interfaceFor(dst, except)
	if err != nil {
		return err
	}
	const unicastIF = 31 // IP_UNICAST_IF and IPV6_UNICAST_IF
	if e := c.Control(func(fd uintptr) {
		if dst.Is4() { // this one is in network byte order
			err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, unicastIF, int(bits.ReverseBytes32(index)))
		} else {
			err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, unicastIF, int(index))
		}
	}); e != nil {
		return e
	}
	return err
}

// interfaceFor returns the index of the interface with the best route to dst
// that is not the one with the given LUID.
func interfaceFor(dst netip.Addr, except uint64) (uint32, error) {
	family := uint16(windows.AF_INET6)
	if dst.Is4() {
		family = windows.AF_INET
	}
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(family, &table); err != nil {
		return 0, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	best, bestBits, bestMetric := uint32(0), -1, uint64(0)
	for _, r := range table.Rows() {
		var a netip.Addr
		if p := &r.DestinationPrefix.Prefix; dst.Is4() {
			a = netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(p)).Addr)
		} else {
			a = netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(p)).Addr)
		}
		n := int(r.DestinationPrefix.PrefixLength)
		if r.InterfaceLuid == except || n < bestBits || !netip.PrefixFrom(a, n).Contains(dst) {
			continue
		}
		iface := windows.MibIpInterfaceRow{Family: family, InterfaceLuid: r.InterfaceLuid}
		if err := windows.GetIpInterfaceEntry(&iface); err != nil || iface.Connected == 0 {
			continue
		}
		if metric := uint64(r.Metric) + uint64(iface.Metric); n > bestBits || metric < bestMetric {
			best, bestBits, bestMetric = r.InterfaceIndex, n, metric
		}
	}
	if bestBits < 0 {
		return 0, fmt.Errorf("no network outside the tunnel leads to %s", dst)
	}
	return best, nil
}
