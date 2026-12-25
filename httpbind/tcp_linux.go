package httpbind

import (
	"crypto/tls"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// maxUnsent is about two TLS records: one to send while the next is prepared.
const maxUnsent = 32 << 10

// tuneTCP does two things. Writes to the connection block while the kernel holds
// maxUnsent that it has not sent yet. Otherwise up to megabytes would wait there,
// where neither the send queues' drops nor their priorities have any effect. Data
// in flight does not count, so throughput does not suffer on long paths.
//
// And the connection uses BBR if the system would use a default that takes every
// lost packet for congestion, which makes one connection slow on a long path. Any
// other choice of the administrator stays.
func tuneTCP(c net.Conn) {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return
	}
	if rc, err := sc.SyscallConn(); err == nil {
		// The tunnel still works without these, on an old kernel or one without BBR.
		rc.Control(func(fd uintptr) {
			unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, maxUnsent)
			cc, _ := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION)
			if cc == "cubic" || cc == "reno" {
				unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr")
			}
		})
	}
}
