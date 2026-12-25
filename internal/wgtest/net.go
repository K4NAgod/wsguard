package wgtest

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// Net is a host with one address behind an in-memory TUN device. It stands in for
// wireguard-go's tun/netstack, which does not build with current gVisor versions.
type Net struct {
	stack *stack.Stack
	proto tcpip.NetworkProtocolNumber
}

// NewTUN returns a TUN device and the host with address ip on its other side.
func NewTUN(ip netip.Addr, mtu int) (tun.Device, *Net, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolCUBIC, udp.NewProtocol},
		HandleLocal:        true,
	})
	sack := tcpip.TCPSACKEnabled(true)
	recovery := tcpip.TCPRecovery(0) // RACK can hang, see package usernat
	// Windows grow as on Linux; gVisor's defaults would limit long paths.
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 6 << 20}
	for _, opt := range []tcpip.SettableTransportProtocolOption{&sack, &recovery, &moderate, &rcv, &snd} {
		if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, opt); err != nil {
			return nil, nil, fmt.Errorf("tcp option: %v", err)
		}
	}
	ep := channel.New(1024, uint32(mtu), "")
	if err := s.CreateNIC(1, ep); err != nil {
		return nil, nil, fmt.Errorf("create NIC: %v", err)
	}
	proto, all := ipv4.ProtocolNumber, header.IPv4EmptySubnet
	if ip.Is6() {
		proto, all = ipv6.ProtocolNumber, header.IPv6EmptySubnet
	}
	addr := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: netip.PrefixFrom(ip, ip.BitLen())}
	if err := s.AddProtocolAddress(1, addr, stack.AddressProperties{}); err != nil {
		return nil, nil, fmt.Errorf("add address: %v", err)
	}
	s.AddRoute(tcpip.Route{Destination: all, NIC: 1})

	d := &memTUN{ep: ep, stack: s, mtu: mtu, events: make(chan tun.Event, 1)}
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.events <- tun.EventUp
	return d, &Net{s, proto}, nil
}

func full(ap netip.AddrPort) *tcpip.FullAddress {
	return &tcpip.FullAddress{NIC: 1, Addr: ap.Addr(), Port: ap.Port()}
}

func (n *Net) DialTCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return gonet.DialContextTCP(ctx, n.stack, *full(to), n.proto)
}

func (n *Net) ListenTCP(at netip.AddrPort) (net.Listener, error) {
	return gonet.ListenTCP(n.stack, *full(at), n.proto)
}

func (n *Net) DialUDP(to netip.AddrPort) (*gonet.UDPConn, error) {
	return gonet.DialUDP(n.stack, nil, full(to), n.proto)
}

func (n *Net) ListenUDP(at netip.AddrPort) (*gonet.UDPConn, error) {
	return gonet.DialUDP(n.stack, full(at), nil, n.proto)
}

type memTUN struct {
	ep     *channel.Endpoint
	stack  *stack.Stack
	mtu    int
	events chan tun.Event
	ctx    context.Context
	cancel context.CancelFunc
}

func (d *memTUN) Name() (string, error)    { return "mem", nil }
func (d *memTUN) File() *os.File           { return nil }
func (d *memTUN) Events() <-chan tun.Event { return d.events }
func (d *memTUN) MTU() (int, error)        { return d.mtu, nil }
func (d *memTUN) BatchSize() int           { return 1 }

func (d *memTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := d.ep.ReadContext(d.ctx)
	if pkt == nil {
		return 0, os.ErrClosed
	}
	view := pkt.ToView()
	pkt.DecRef()
	defer view.Release()
	sizes[0] = copy(bufs[0][offset:], view.AsSlice())
	return 1, nil
}

func (d *memTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		proto := ipv4.ProtocolNumber
		if b[offset]>>4 == 6 {
			proto = ipv6.ProtocolNumber
		}
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b[offset:])})
		d.ep.InjectInbound(proto, pkb)
		pkb.DecRef()
	}
	return len(bufs), nil
}

// Close is called once, by the WireGuard device.
func (d *memTUN) Close() error {
	d.cancel()
	d.stack.RemoveNIC(1)
	d.stack.Close()
	d.ep.Close()
	close(d.events)
	return nil
}
