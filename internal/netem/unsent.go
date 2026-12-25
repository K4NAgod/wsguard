package netem

import (
	"net"
	"net/netip"
	"sync"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// sentTracker blocks writes to a host's TCP connections while too much of what was
// written has not been sent, as Linux does with TCP_NOTSENT_LOWAT. gVisor has no
// such option, so this follows the sequence numbers that leave the host.
type sentTracker struct {
	limit uint32
	mu    sync.Mutex
	cond  sync.Cond // some connection sent data or closed
	conns map[flow]*progress
}

type flow struct {
	local  uint16
	remote netip.AddrPort
}

type progress struct {
	written, sent uint32 // sequence numbers
	closed        bool
}

func newSentTracker(limit int) *sentTracker {
	t := &sentTracker{limit: uint32(limit), conns: map[flow]*progress{}}
	t.cond.L = &t.mu
	return t
}

// observe notes a packet that leaves the host.
func (t *sentTracker) observe(packet []byte) {
	if t == nil {
		return
	}
	ip := header.IPv4(packet)
	if ip.TransportProtocol() != header.TCPProtocolNumber {
		return
	}
	tcp := header.TCP(ip.Payload())
	dst, _ := netip.AddrFromSlice(ip[16:20])
	f := flow{tcp.SourcePort(), netip.AddrPortFrom(dst, tcp.DestinationPort())}
	end := tcp.SequenceNumber() + uint32(len(tcp.Payload()))
	t.mu.Lock()
	defer t.mu.Unlock()
	if tcp.Flags().Contains(header.TCPFlagSyn) {
		if t.conns[f] == nil {
			t.conns[f] = &progress{written: end + 1, sent: end + 1}
		}
	} else if p := t.conns[f]; p != nil && int32(end-p.sent) > 0 {
		p.sent = end
		t.cond.Broadcast()
	}
}

func (t *sentTracker) wrap(nc net.Conn) net.Conn {
	if t == nil {
		return nc
	}
	local, _ := netip.ParseAddrPort(nc.LocalAddr().String())
	remote, _ := netip.ParseAddrPort(nc.RemoteAddr().String())
	t.mu.Lock()
	defer t.mu.Unlock()
	return &limitedConn{Conn: nc, t: t, p: t.conns[flow{local.Port(), remote}]}
}

type limitedConn struct {
	net.Conn
	t *sentTracker
	p *progress
}

func (c *limitedConn) Write(b []byte) (int, error) {
	c.t.mu.Lock()
	for !c.p.closed && c.p.written-c.p.sent >= c.t.limit {
		c.t.cond.Wait()
	}
	c.p.written += uint32(len(b))
	c.t.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *limitedConn) Close() error {
	c.t.mu.Lock()
	c.p.closed = true
	c.t.cond.Broadcast()
	c.t.mu.Unlock()
	return c.Conn.Close()
}

type listener struct {
	net.Listener
	t *sentTracker
}

func (l listener) Accept() (net.Conn, error) {
	nc, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.t.wrap(nc), nil
}
