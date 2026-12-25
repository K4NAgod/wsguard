package httpbind

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// Serve serves h over HTTP/1.1 and HTTP/2 on ln and over HTTP/3 on pc until ctx is
// done or one of them fails. Either may be nil, to offer only one mode. h is
// usually a Bind, or a mux that routes one path to it.
func Serve(ctx context.Context, ln net.Listener, pc net.PacketConn, cfg *tls.Config, h http.Handler) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 2)

	if ln != nil {
		srv := newServer(ctx, h)
		srv.TLSConfig = cfg.Clone()
		if err := http2.ConfigureServer(srv, newHTTP2()); err != nil {
			return err
		}
		defer srv.Close()
		go func() { errc <- srv.ServeTLS(ln, "", "") }()
	}
	if pc != nil {
		srv := &http3.Server{
			Handler:            h,
			TLSConfig:          http3.ConfigureTLSConfig(cfg.Clone()),
			QUICConfig:         quicConfig(),
			EnableDatagrams:    true,
			AdditionalSettings: webTransportSettings,
		}
		defer srv.Close()
		go func() { errc <- srv.Serve(pc) }()
	}

	select {
	case <-ctx.Done():
		return nil
	case err := <-errc:
		return errors.Join(errors.New("httpbind: server stopped"), err)
	}
}

// ServeProxied serves h over cleartext HTTP/1.1 and HTTP/2 on ln, for a reverse
// proxy that terminates TLS. It believes the proxy's X-Forwarded-For header, so ln
// must be reachable only by the proxy.
func ServeProxied(ctx context.Context, ln net.Listener, h http.Handler) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	srv := newServer(ctx, h2c.NewHandler(forwardedFor(h), newHTTP2()))
	defer context.AfterFunc(ctx, func() { srv.Close() })()
	err := srv.Serve(ln)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// forwardedFor sets RemoteAddr to the address the proxy saw, which it appends to
// any the client sent. WireGuard's handshake rate limiter is keyed on it.
func forwardedFor(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.Header.Values("X-Forwarded-For"); len(v) > 0 {
			last := v[len(v)-1]
			last = strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:])
			if a, err := netip.ParseAddr(last); err == nil {
				r = r.WithContext(r.Context()) // a shallow copy
				r.RemoteAddr = netip.AddrPortFrom(a, 0).String()
			}
		}
		h.ServeHTTP(w, r)
	})
}

func newServer(ctx context.Context, h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		// Close does not end upgraded HTTP/1.1 connections; their context does.
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnContext: func(ctx context.Context, c net.Conn) context.Context { limitUnsent(c); return ctx },
	}
}

func newHTTP2() *http2.Server {
	return &http2.Server{MaxUploadBufferPerConnection: h2ReceiveWindow, MaxUploadBufferPerStream: h2ReceiveWindow}
}
