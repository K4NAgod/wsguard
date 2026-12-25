package httpbind

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// A WebTransport session is an extended CONNECT stream; its datagrams are that
// stream's HTTP Datagrams (RFC 9297). WireGuard needs nothing else, so this uses
// quic-go's HTTP/3 directly and does not support WebTransport streams.

// HTTP/3 settings by which the WebTransport drafts in use announce support.
var webTransportSettings = map[uint64]uint64{
	0x2b603742: 1, // SETTINGS_ENABLE_WEBTRANSPORT, draft-02
	0xc671706a: 1, // SETTINGS_WEBTRANSPORT_MAX_SESSIONS, draft-07
}

func supportsWebTransport(s *http3.Settings) bool {
	for id := range webTransportSettings {
		if s.Other[id] > 0 {
			return s.EnableExtendedConnect && s.EnableDatagrams
		}
	}
	return false
}

func quicConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams: true,
		// Large enough for a WireGuard packet at tunnel MTU 1280 from the start.
		// The handshake pads to this size, so on a path that cannot carry it the
		// handshake fails and the client falls back to h2.
		InitialPacketSize:    1350,
		HandshakeIdleTimeout: 5 * time.Second,
		KeepAlivePeriod:      5 * time.Second,
		MaxIdleTimeout:       15 * time.Second, // time to notice that UDP got blocked
	}
}

func isWebTransport(r *http.Request) bool {
	return r.Proto == "webtransport" || r.Proto == "webtransport-h3"
}

type h3Stream interface {
	io.Reader
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

type wtLink struct {
	str     h3Stream
	ctx     context.Context // done when the session has ended
	cancel  context.CancelFunc
	dispose func()
}

func newWTLink(str h3Stream, dispose func()) *wtLink {
	l := &wtLink{str: str, dispose: dispose}
	l.ctx, l.cancel = context.WithCancel(context.Background())
	go func() {
		// The stream carries only capsules, none of which matter here. Its end is
		// the end of the session.
		io.Copy(io.Discard, str)
		l.cancel()
	}()
	return l
}

func (l *wtLink) mode() mode { return modeH3 }

func (l *wtLink) close() {
	l.cancel()
	l.dispose()
}

func (l *wtLink) send(_ context.Context, batch []datagram) error {
	for _, d := range batch {
		if l.ctx.Err() != nil {
			return net.ErrClosed
		}
		err := l.str.SendDatagram(d.bytes())
		var tooLarge *quic.DatagramTooLargeError
		if err != nil && !errors.As(err, &tooLarge) { // too large: lost, as above any path MTU
			return err
		}
	}
	return nil
}

func (l *wtLink) recv(ctx context.Context) (datagram, error) {
	// A datagram read is canceled by either context.
	rctx, cancel := context.WithCancel(l.ctx)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()
	p, err := l.str.ReceiveDatagram(rctx)
	if err != nil {
		return datagram{}, err
	}
	return copyDatagram(p), nil
}

func (b *Bind) dialH3(ctx context.Context, u *url.URL) (_ link, err error) {
	host, port, err := net.SplitHostPort(hostPort(u))
	if err != nil {
		return nil, err
	}
	portNum, err := net.DefaultResolver.LookupPort(ctx, "udp", port)
	if err != nil {
		return nil, err
	}
	addrs, err := b.opts.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	// Like package net, prefer IPv4 where only one address is tried.
	server := addrs[max(0, slices.IndexFunc(addrs, func(a netip.Addr) bool { return a.Unmap().Is4() }))].Unmap()
	pc, err := b.opts.ListenUDP(server)
	if err != nil {
		return nil, err
	}
	qt := &quic.Transport{Conn: pc}
	dispose := func() { qt.Close(); pc.Close() }
	defer func() {
		if err != nil {
			dispose()
		}
	}()
	qc, err := qt.Dial(ctx, net.UDPAddrFromAddrPort(netip.AddrPortFrom(server, uint16(portNum))), b.clientTLS(u, http3.NextProtoH3), quicConfig())
	if err != nil {
		return nil, err
	}
	tr := &http3.Transport{EnableDatagrams: true, AdditionalSettings: webTransportSettings}
	cc := tr.NewClientConn(qc)
	select {
	case <-cc.ReceivedSettings():
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if !supportsWebTransport(cc.Settings()) {
		return nil, errors.New("server or proxy does not support WebTransport") // CDNs, typically
	}
	str, err := cc.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { str.CancelRead(0); str.CancelWrite(0) })
	hu := *u
	hu.Scheme = "https"
	req := &http.Request{
		Method: http.MethodConnect, Proto: "webtransport", URL: &hu, Host: hu.Host, Header: b.requestHeader(),
	}
	if err := str.SendRequestHeader(req); err != nil {
		return nil, err
	}
	resp, err := str.ReadResponse()
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server refused WebTransport: %s", resp.Status)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	return newWTLink(str, func() {
		cc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		dispose()
	}), nil
}

func acceptH3(w http.ResponseWriter, r *http.Request) (link, error) {
	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		http.Error(w, "HTTP/3 stream unavailable", http.StatusInternalServerError)
		return nil, errors.New("httpbind: the handler must be served by http3.Server without wrapping the ResponseWriter")
	}
	w.Header().Set("Sec-Webtransport-Http3-Draft", "draft02")
	w.WriteHeader(http.StatusOK)
	if err := http.NewResponseController(w).Flush(); err != nil {
		return nil, err
	}
	str := streamer.HTTPStream()
	return newWTLink(str, func() {
		str.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		str.Close()
	}), nil
}
