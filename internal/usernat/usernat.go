// Package usernat lets WireGuard peers reach the internet through ordinary sockets
// of this process, for systems whose own NAT is unsuitable. It ends the peers' TCP
// connections, and passes on UDP and pings; other protocols are dropped.
package usernat

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	nic         = 1
	dialTimeout = 15 * time.Second
	maxDials    = 1024 // TCP connections being opened
	maxFlows    = 4096 // UDP sockets
	maxDatagram = 16 << 10
	maxPings    = 64
)

// Options configures New.
type Options struct {
	// Tunnel has the addresses inside the tunnel. Their packets go to the device.
	Tunnel []netip.Prefix
	// Ping sends an echo request and reports whether a reply came. Without it,
	// pings are dropped.
	Ping func(dst netip.Addr, data []byte) bool
}

// nat is a TUN device that keeps packets for the internet from the real one.
type nat struct {
	tun.Device
	opts   Options
	ctx    context.Context
	cancel context.CancelFunc
	stack  *stack.Stack
	ep     *channel.Endpoint // packets from the stack to the peers
	notify chan struct{}     // ep has some
	real   chan batch        // packets from the device
	taken  chan struct{}     // Read is done with a batch
	pings  chan struct{}     // limits their number

	own atomic.Pointer[map[netip.Addr]bool] // this machine's addresses

	mu    sync.Mutex
	flows map[netip.AddrPort]*flow // by the peer's address

	// Changed by tests.
	dial   func(context.Context, netip.AddrPort) (net.Conn, error)
	listen func(network string) (net.PacketConn, error)
	idle   func(port uint16) time.Duration
}

type batch struct {
	bufs  [][]byte
	sizes []int
	n     int
	err   error
}

// New returns a device that shares dev with the NAT, and closes it.
func New(dev tun.Device, opts Options) (tun.Device, error) { return start(dev, opts, nil) }

func start(dev tun.Device, opts Options, change func(*nat)) (*nat, error) {
	mtu, err := dev.MTU()
	if err != nil {
		return nil, err
	}
	n := &nat{
		Device: dev, opts: opts, notify: make(chan struct{}, 1), real: make(chan batch), taken: make(chan struct{}),
		pings: make(chan struct{}, maxPings), flows: map[netip.AddrPort]*flow{},
		dial: func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", to.String())
		},
		listen: func(network string) (net.PacketConn, error) { return net.ListenPacket(network, ":0") },
		idle: func(port uint16) time.Duration {
			if port == 53 {
				return 20 * time.Second
			}
			return 3 * time.Minute
		},
	}
	if change != nil {
		change(n)
	}
	if err := n.setup(uint32(mtu)); err != nil {
		return nil, fmt.Errorf("user space NAT: %w", err)
	}
	n.ctx, n.cancel = context.WithCancel(context.Background())
	n.findOwn()
	go n.watchOwn()
	go n.readDevice()
	return n, nil
}

func (n *nat) setup(mtu uint32) error {
	n.stack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolCUBIC, udp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	// gVisor's default, RACK, is faster but can hang: when the last data is lost and
	// a FIN is sent as the tail loss probe, it stops all retransmission timers.
	recovery := tcpip.TCPRecovery(0)
	// While gVisor recovers from losses it can measure round trips that are far too
	// long, and would then wait many seconds before it sends a packet again. With
	// these a connection still survives four minutes without any answer.
	maxRTO, retries := tcpip.TCPMaxRTOOption(2*time.Second), tcpip.TCPMaxRetriesOption(120)
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 6 << 20}
	for _, o := range []tcpip.SettableTransportProtocolOption{&sack, &recovery, &maxRTO, &retries, &moderate, &rcv, &snd} {
		if err := n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			return fmt.Errorf("TCP option: %v", err)
		}
	}
	n.ep = channel.New(1024, mtu, "")
	n.ep.AddNotify(n)
	if err := n.stack.CreateNIC(nic, n.ep); err != nil {
		return fmt.Errorf("create NIC: %v", err)
	}
	// Take packets for any address, and answer with that address.
	if err := n.stack.SetPromiscuousMode(nic, true); err != nil {
		return fmt.Errorf("promiscuous mode: %v", err)
	}
	if err := n.stack.SetSpoofing(nic, true); err != nil {
		return fmt.Errorf("spoofing: %v", err)
	}
	n.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nic})
	n.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nic})
	n.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(n.stack, 0, maxDials, n.handleTCP).HandlePacket)
	n.stack.SetTransportProtocolHandler(udp.ProtocolNumber, n.handleUDP)
	return nil
}

func (n *nat) Close() error {
	n.cancel() // closes all connections
	err := n.Device.Close()
	n.stack.RemoveNIC(nic)
	n.stack.Close()
	n.ep.Close()
	return err
}

// readDevice passes the device's packets to Read, which cannot wait for the
// device and the stack at once by itself.
func (n *nat) readDevice() {
	b := batch{bufs: make([][]byte, n.BatchSize()), sizes: make([]int, n.BatchSize())}
	for i := range b.bufs {
		b.bufs[i] = make([]byte, 65535+readOffset)
	}
	for {
		b.n, b.err = n.Device.Read(b.bufs, b.sizes, readOffset)
		select {
		case n.real <- b:
		case <-n.ctx.Done():
			return
		}
		select {
		case <-n.taken:
		case <-n.ctx.Done():
			return
		}
		if errors.Is(b.err, os.ErrClosed) {
			return
		}
	}
}

const readOffset = 16 // some devices need room for a header

// WriteNotify implements channel.Notification.
func (n *nat) WriteNotify() {
	select {
	case n.notify <- struct{}{}:
	default:
	}
}

func (n *nat) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	fromDevice := func(b batch) (int, error) {
		for i := range b.n {
			sizes[i] = copy(bufs[i][offset:], b.bufs[i][readOffset:readOffset+b.sizes[i]])
		}
		num, err := b.n, b.err
		select {
		case n.taken <- struct{}{}:
		case <-n.ctx.Done():
		}
		return num, err
	}
	for {
		select {
		case b := <-n.real:
			return fromDevice(b)
		default:
		}
		num := 0
		for num < len(bufs) {
			pkt := n.ep.Read()
			if pkt == nil {
				break
			}
			at := bufs[num][offset:]
			sizes[num] = 0
			for _, s := range pkt.AsSlices() {
				sizes[num] += copy(at[sizes[num]:], s)
			}
			pkt.DecRef()
			num++
		}
		if num > 0 {
			return num, nil
		}
		select {
		case b := <-n.real:
			return fromDevice(b)
		case <-n.notify:
		case <-n.ctx.Done():
			return 0, os.ErrClosed
		}
	}
}

// Write takes packets from the peers. WireGuard calls it concurrently.
func (n *nat) Write(bufs [][]byte, offset int) (int, error) {
	var device [][]byte
	for _, b := range bufs {
		p := b[offset:]
		dst, ok := destination(p)
		if !ok {
			continue
		}
		if n.forDevice(dst) {
			device = append(device, b)
			continue
		}
		if proto := protocol(p); proto == icmp4 || proto == icmp6 {
			n.ping(p, dst)
			continue
		}
		proto := ipv4.ProtocolNumber
		if dst.Is6() {
			proto = ipv6.ProtocolNumber
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		n.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
	if len(device) > 0 {
		if _, err := n.Device.Write(device, offset); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

const icmp4, icmp6 = 1, 58

func destination(p []byte) (a netip.Addr, ok bool) {
	switch {
	case len(p) >= header.IPv4MinimumSize && p[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(p[16:20])), true
	case len(p) >= header.IPv6MinimumSize && p[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(p[24:40])), true
	}
	return a, false
}

func protocol(p []byte) byte {
	if p[0]>>4 == 4 {
		return p[9]
	}
	return p[6]
}

// forDevice reports whether the operating system should get packets to dst, as it
// would without NAT. It must see those to its own addresses: sockets of this
// process would reach services there as if from this machine, past the firewall.
func (n *nat) forDevice(dst netip.Addr) bool {
	if !dst.IsGlobalUnicast() || dst.Is4In6() || (*n.own.Load())[dst] {
		return true
	}
	for _, p := range n.opts.Tunnel {
		if p.Contains(dst) {
			return true
		}
	}
	return false
}

func (n *nat) findOwn() {
	addrs, err := net.InterfaceAddrs()
	if err != nil && n.own.Load() != nil {
		return
	}
	own := map[netip.Addr]bool{}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			own[p.Addr().Unmap()] = true
		}
	}
	n.own.Store(&own)
}

func (n *nat) watchOwn() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			n.findOwn()
		case <-n.ctx.Done():
			return
		}
	}
}

// handleTCP connects to the destination first, so that the peer sees a refused
// connection as such.
func (n *nat) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	ctx, cancel := context.WithTimeout(n.ctx, dialTimeout)
	out, err := n.dial(ctx, id.Local)
	cancel()
	if err != nil {
		r.Complete(true)
		return
	}
	defer out.Close()
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	r.Complete(terr != nil)
	if terr != nil {
		return
	}
	// Notice when a peer is gone for good.
	idle, interval := tcpip.KeepaliveIdleOption(2*time.Minute), tcpip.KeepaliveIntervalOption(30*time.Second)
	ep.SetSockOpt(&idle)
	ep.SetSockOpt(&interval)
	ep.SocketOptions().SetKeepAlive(true)
	in := gonet.NewTCPConn(&wq, ep)
	defer in.Close()

	defer context.AfterFunc(n.ctx, func() { in.Close(); out.Close() })()
	done := make(chan struct{})
	go func() {
		defer close(done)
		pipe(out, in)
	}()
	pipe(in, out)
	<-done
}

// pipe copies until the end of from, and passes that end on. After an error it
// closes both, which also ends the other direction.
func pipe(to, from net.Conn) {
	_, err := io.Copy(to, from)
	if err == nil {
		err = to.(interface{ CloseWrite() error }).CloseWrite()
	}
	if err != nil {
		to.Close()
		from.Close()
	}
}

// flow is the socket for one address and port of a peer. It talks to all
// destinations, so that direct connections between two such peers can work.
type flow struct {
	pc   net.PacketConn
	last atomic.Int64 // when it was used, in Unix nanoseconds
}

func (n *nat) handleUDP(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	h := header.UDP(pkt.TransportHeader().Slice())
	data := pkt.Data().AsRange().ToSlice()
	size := int(h.Length()) - header.UDPMinimumSize
	if size < 0 || size > len(data) {
		return true
	}
	if f := n.flow(id.Remote, id.Local.Port()); f != nil {
		f.last.Store(time.Now().UnixNano())
		f.pc.WriteTo(data[:size], net.UDPAddrFromAddrPort(id.Local))
	}
	return true
}

func (n *nat) flow(src netip.AddrPort, port uint16) *flow {
	n.mu.Lock()
	defer n.mu.Unlock()
	if f := n.flows[src]; f != nil {
		return f
	}
	if len(n.flows) >= maxFlows || n.ctx.Err() != nil {
		return nil
	}
	network := "udp4"
	if src.Addr().Is6() {
		network = "udp6"
	}
	pc, err := n.listen(network)
	if err != nil {
		return nil
	}
	f := &flow{pc: pc}
	f.last.Store(time.Now().UnixNano())
	n.flows[src] = f
	go n.serve(f, src, n.idle(port))
	return f
}

// serve passes answers to the peer until the flow is idle.
func (n *nat) serve(f *flow, peer netip.AddrPort, idle time.Duration) {
	defer context.AfterFunc(n.ctx, func() { f.pc.Close() })()
	defer func() {
		n.mu.Lock()
		delete(n.flows, peer)
		n.mu.Unlock()
		f.pc.Close()
	}()
	b := make([]byte, header.UDPMinimumSize+maxDatagram)
	for {
		end := time.Unix(0, f.last.Load()).Add(idle)
		if !time.Now().Before(end) {
			return
		}
		f.pc.SetReadDeadline(end)
		num, from, err := f.pc.ReadFrom(b[header.UDPMinimumSize:])
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil { // such as an ICMP error or a datagram that is too long
			time.Sleep(time.Millisecond)
			continue
		}
		f.last.Store(time.Now().UnixNano())
		ap := from.(*net.UDPAddr).AddrPort()
		h := header.UDP(b[:header.UDPMinimumSize])
		h.Encode(&header.UDPFields{SrcPort: ap.Port(), DstPort: peer.Port(), Length: uint16(len(h) + num)})
		n.send(udp.ProtocolNumber, ap.Addr().Unmap(), peer.Addr(), b[:len(h)+num], 6)
	}
}

// send sends a transport packet to a peer. sum is where its checksum goes, which
// must be zero before.
func (n *nat) send(proto tcpip.TransportProtocolNumber, from, to netip.Addr, p []byte, sum int) {
	network, initial := ipv4.ProtocolNumber, uint16(0)
	if to.Is6() {
		network = ipv6.ProtocolNumber
	}
	if proto != header.ICMPv4ProtocolNumber {
		initial = header.PseudoHeaderChecksum(proto, from, to, uint16(len(p)))
	}
	x := ^checksum.Checksum(p, initial)
	if x == 0 && proto == udp.ProtocolNumber {
		x = 0xffff // zero means that there is none
	}
	checksum.Put(p[sum:], x)

	r, err := n.stack.FindRoute(nic, from, to, network, false)
	if err != nil {
		return
	}
	defer r.Release()
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: int(r.MaxHeaderLength()), Payload: buffer.MakeWithData(p)})
	defer pkt.DecRef()
	pkt.TransportProtocolNumber = proto
	r.WritePacket(stack.NetworkHeaderParams{Protocol: proto, TTL: 64}, pkt)
}

// ping handles an ICMP packet: it forwards echo requests and drops all else.
func (n *nat) ping(p []byte, dst netip.Addr) {
	var src netip.Addr
	var msg []byte
	proto, request, reply := header.ICMPv4ProtocolNumber, byte(header.ICMPv4Echo), byte(header.ICMPv4EchoReply)
	if dst.Is4() {
		h := header.IPv4(p)
		if !h.IsValid(len(p)) || h.More() || h.FragmentOffset() != 0 {
			return
		}
		src, msg = netip.AddrFrom4([4]byte(p[12:16])), h.Payload()
	} else {
		h := header.IPv6(p)
		if !h.IsValid(len(p)) {
			return
		}
		src, msg = netip.AddrFrom16([16]byte(p[8:24])), h.Payload()
		proto, request, reply = header.ICMPv6ProtocolNumber, byte(header.ICMPv6EchoRequest), byte(header.ICMPv6EchoReply)
	}
	if n.opts.Ping == nil || len(msg) < 8 || msg[0] != request {
		return
	}
	select {
	case n.pings <- struct{}{}:
	default:
		return
	}
	msg = append([]byte(nil), msg...) // p is reused after this
	go func() {
		defer func() { <-n.pings }()
		if n.opts.Ping(dst, msg[8:]) {
			msg[0], msg[2], msg[3] = reply, 0, 0
			n.send(proto, dst, src, msg, 2)
		}
	}()
}
