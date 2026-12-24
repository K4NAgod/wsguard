package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// outside opens the tunnel's own connections so that they do not go through the
// tunnel, whatever is routed into it. It works per socket rather than with a route
// for the server's address: that address can change at any time, above all behind a
// CDN, and other programs that use the same address stay in the tunnel.
type outside struct {
	// control prepares a socket for reaching dst.
	control  func(dst netip.Addr, c syscall.RawConn) error
	resolver *net.Resolver

	mu    sync.Mutex
	known map[string][]netip.Addr // the last addresses of each host
}

func newOutside(control func(netip.Addr, syscall.RawConn) error) *outside {
	return &outside{control: control, resolver: net.DefaultResolver, known: map[string][]netip.Addr{}}
}

func (o *outside) dialer() *net.Dialer {
	return &net.Dialer{Control: func(_, address string, c syscall.RawConn) error {
		a, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		return o.control(a.Addr().Unmap(), c)
	}}
}

// resolve looks up a host. If that fails it returns the addresses known from
// before, because the name server may be reachable only through the tunnel.
func (o *outside) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	o.mu.Lock()
	known := o.known[host]
	o.mu.Unlock()
	if known != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 3*time.Second) // leave time to dial
		defer cancel()
	}
	addrs, err := o.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		if known != nil {
			return known, nil
		}
		return nil, err
	}
	for i, a := range addrs {
		addrs[i] = a.Unmap()
	}
	o.mu.Lock()
	o.known[host] = addrs
	o.mu.Unlock()
	return addrs, nil
}

// dialTCP connects to the first address that answers. It tries them in order,
// each a little after the one before or at once when that fails.
func (o *outside) dialTCP(ctx context.Context, _, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addrs, err := o.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		c   net.Conn
		err error
	}
	results := make(chan result, len(addrs))
	next, pending := 0, 0
	start := func() {
		if next == len(addrs) {
			return
		}
		a := net.JoinHostPort(addrs[next].String(), port)
		next++
		pending++
		go func() {
			c, err := o.dialer().DialContext(ctx, "tcp", a)
			results <- result{c, err}
		}()
	}
	var errs []error
	for start(); pending > 0; {
		select {
		case <-time.After(300 * time.Millisecond):
			start()
		case r := <-results:
			pending--
			if r.err != nil {
				errs = append(errs, r.err)
				start()
				continue
			}
			go func(n int) {
				for range n {
					if r := <-results; r.err == nil {
						r.c.Close()
					}
				}
			}(pending)
			return r.c, nil
		}
	}
	return nil, errors.Join(errs...)
}

func (o *outside) listenUDP(server netip.Addr) (net.PacketConn, error) {
	network := "udp6"
	if server.Is4() {
		network = "udp4"
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error { return o.control(server, c) }}
	return lc.ListenPacket(context.Background(), network, ":0")
}
