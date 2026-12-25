package httpbind

import (
	"crypto/tls"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// maxUnsent is about two TLS records: one to send while the next is prepared.
const maxUnsent = 32 << 10

// limitUnsent makes writes to a TCP connection block while the kernel holds this
// much that it has not sent yet. Otherwise up to megabytes would wait there, where
// neither the send queues' drops nor their priorities have any effect. Data in
// flight does not count, so throughput does not suffer on long paths.
func limitUnsent(c net.Conn) {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return
	}
	if rc, err := sc.SyscallConn(); err == nil {
		// Without it, on a kernel before 3.12, the tunnel still works.
		rc.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, maxUnsent) })
	}
}
