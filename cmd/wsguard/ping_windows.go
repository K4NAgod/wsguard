package main

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	icmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	icmp6CreateFile = iphlpapi.NewProc("Icmp6CreateFile")
	icmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	icmpSendEcho    = iphlpapi.NewProc("IcmpSendEcho")
	icmp6SendEcho2  = iphlpapi.NewProc("Icmp6SendEcho2")
)

// ping sends an echo request and waits for the reply.
func ping(dst netip.Addr, data []byte) bool {
	const timeout = 4000 // milliseconds
	create := icmpCreateFile
	if dst.Is6() {
		create = icmp6CreateFile
	}
	h, _, _ := create.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return false
	}
	defer icmpCloseHandle.Call(h)

	var request *byte
	if len(data) > 0 {
		request = &data[0]
	}
	// Room for the reply structure, the data, and an ICMP error or status block.
	reply := make([]uint64, (128+len(data))/8+1)
	size := uintptr(len(reply) * 8)
	var n uintptr
	status := 4 // offset in ICMP_ECHO_REPLY
	if dst.Is4() {
		a := dst.As4()
		n, _, _ = icmpSendEcho.Call(h, uintptr(*(*uint32)(unsafe.Pointer(&a))), uintptr(unsafe.Pointer(request)), uintptr(len(data)),
			0, uintptr(unsafe.Pointer(&reply[0])), size, timeout)
	} else {
		status = 28 // in ICMPV6_ECHO_REPLY
		from := windows.RawSockaddrInet6{Family: windows.AF_INET6}
		to := windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: dst.As16()}
		n, _, _ = icmp6SendEcho2.Call(h, 0, 0, 0, uintptr(unsafe.Pointer(&from)), uintptr(unsafe.Pointer(&to)),
			uintptr(unsafe.Pointer(request)), uintptr(len(data)), 0, uintptr(unsafe.Pointer(&reply[0])), size, timeout)
	}
	return n > 0 && *(*uint32)(unsafe.Add(unsafe.Pointer(&reply[0]), status)) == 0
}
