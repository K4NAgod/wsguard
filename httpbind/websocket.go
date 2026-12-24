package httpbind

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	_ "unsafe" // for go:linkname

	"github.com/coder/websocket"
	"golang.org/x/net/http2"
)

// pingInterval is below the 60s and 100s idle limits common in proxies.
const pingInterval = 25 * time.Second

// x/net/http2 servers support extended CONNECT but only when the process starts
// with GODEBUG=http2xconnect=1, because most WebSocket packages cannot handle it.
// This one can. TestTunnel fails if a new x/net version changes this.
//
//go:linkname disableExtendedConnectProtocol golang.org/x/net/http2.disableExtendedConnectProtocol
var disableExtendedConnectProtocol bool

func init() { disableExtendedConnectProtocol = false }

// wsLink carries one datagram per binary WebSocket message.
type wsLink struct {
	ws     *websocket.Conn
	conn   *corkedConn // below ws
	m      mode
	cancel context.CancelFunc // stops the pinger
}

func newWSLink(ws *websocket.Conn, conn *corkedConn, m mode, ping bool) *wsLink {
	ws.SetReadLimit(maxDatagram)
	ctx, cancel := context.WithCancel(context.Background())
	l := &wsLink{ws: ws, conn: conn, m: m, cancel: cancel}
	if ping {
		go l.ping(ctx)
	}
	return l
}

func (l *wsLink) mode() mode { return l.m }

func (l *wsLink) close() {
	l.cancel()
	l.ws.CloseNow()
}

func (l *wsLink) send(ctx context.Context, batch []datagram) error {
	defer time.AfterFunc(writeTimeout, l.close).Stop()
	if len(batch) > 1 {
		l.conn.cork()
	}
	for _, d := range batch {
		if err := l.ws.Write(ctx, websocket.MessageBinary, d.bytes()); err != nil {
			return err
		}
	}
	return l.conn.uncork()
}

func (l *wsLink) recv(ctx context.Context, p []byte) (int, error) {
	for {
		typ, r, err := l.ws.Reader(ctx)
		if err != nil {
			return 0, err
		}
		n, err := io.ReadFull(r, p)
		if err == nil { // p is full; the message must end here
			_, err = io.Copy(io.Discard, r)
		} else if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = nil
		}
		if err != nil {
			return 0, err
		}
		if typ == websocket.MessageBinary && n > 0 {
			return n, nil
		}
	}
}

// ping detects dead paths and keeps idle connections open through proxies.
func (l *wsLink) ping(ctx context.Context) {
	t := time.NewTicker(pingInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pctx, cancel := context.WithTimeout(ctx, writeTimeout)
			err := l.ws.Ping(pctx)
			cancel()
			if err != nil {
				l.close()
				return
			}
		}
	}
}

// dialWebSocket tries HTTP/2 and then HTTP/1.1. An HTTP/2 proxy that lacks RFC
// 8441 says so in its first SETTINGS frame. One that has it can still fail to
// reach a server behind it that way, so any refusal leads to HTTP/1.1. A failure
// to connect does not: it says nothing about what the server supports.
func (b *Bind) dialWebSocket(ctx context.Context, u *url.URL) (link, error) {
	l, h2Err := b.dialH2(ctx, u)
	if !errors.Is(h2Err, errNoH2WebSocket) {
		return l, h2Err
	}
	l, h1Err := b.dialH1(ctx, u)
	if h1Err != nil {
		return nil, errors.Join(h2Err, fmt.Errorf("HTTP/1.1: %w", h1Err))
	}
	return l, nil
}

// errNoH2WebSocket means that a working HTTP server refused RFC 8441.
var errNoH2WebSocket = errors.New("no WebSocket over HTTP/2")

// ---- HTTP/1.1 (RFC 6455) ----

func (b *Bind) dialH1(ctx context.Context, u *url.URL) (link, error) {
	tr := &http.Transport{
		DialContext:     b.opts.DialTCP,
		TLSClientConfig: b.clientTLS(u, "http/1.1"),
	}
	c := &corkedConn{}
	ws, _, err := websocket.Dial(ctx, "wss://"+u.Host+u.RequestURI(), &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: corkedTransport{tr, c}},
		HTTPHeader: b.requestHeader(),
	})
	if err != nil {
		return nil, err
	}
	return newWSLink(ws, c, modeH1, true), nil
}

func acceptH1(w http.ResponseWriter, r *http.Request) (link, error) {
	h := &corkedHijacker{ResponseWriter: w}
	ws, err := websocket.Accept(h, r, nil)
	if err != nil {
		return nil, err
	}
	return newWSLink(ws, &h.conn, modeH1, false), nil
}

// corkedTransport and corkedHijacker put a corkedConn below the websocket package,
// on the client and the server.
type corkedTransport struct {
	http.RoundTripper
	conn *corkedConn
}

func (t corkedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.RoundTripper.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if rwc, ok := resp.Body.(io.ReadWriteCloser); ok {
		t.conn.rwc = rwc
		resp.Body = t.conn
	}
	return resp, nil
}

type corkedHijacker struct {
	http.ResponseWriter
	conn corkedConn
}

func (h *corkedHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	nc, brw, err := http.NewResponseController(h.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	h.conn.rwc = nc
	brw.Writer.Reset(&h.conn)
	return &h.conn, brw, nil
}

// ---- HTTP/2 (RFC 8441) ----
//
// The websocket package only knows the HTTP/1.1 handshake. After the handshake
// the bytes are the same, so both sides translate between that handshake and an
// extended CONNECT stream, and leave the framing to the package.

func (b *Bind) dialH2(ctx context.Context, u *url.URL) (link, error) {
	hu := *u
	hu.Scheme = "https"
	c := &corkedConn{}
	ws, _, err := websocket.Dial(ctx, hu.String(), &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: corkedTransport{h2Upgrader{b}, c}},
		HTTPHeader: b.requestHeader(),
	})
	if err != nil {
		return nil, err
	}
	return newWSLink(ws, c, modeH2, true), nil
}

// h2Upgrader answers an HTTP/1.1 WebSocket upgrade request by opening an extended
// CONNECT stream on a new HTTP/2 connection.
type h2Upgrader struct{ b *Bind }

func (h h2Upgrader) RoundTrip(r *http.Request) (_ *http.Response, err error) {
	cfg := h.b.clientTLS(r.URL, http2.NextProtoTLS, "http/1.1")
	raw, err := h.b.opts.DialTCP(r.Context(), "tcp", hostPort(r.URL))
	if err != nil {
		return nil, err
	}
	nc := tls.Client(raw, cfg)
	defer func() {
		if err != nil {
			raw.Close()
		}
	}()
	if err := nc.HandshakeContext(r.Context()); err != nil {
		return nil, err
	}
	if nc.ConnectionState().NegotiatedProtocol != http2.NextProtoTLS {
		return nil, fmt.Errorf("%w: server does not offer HTTP/2", errNoH2WebSocket)
	}
	cc, err := new(http2.Transport).NewClientConn(nc)
	if err != nil {
		return nil, err
	}

	// The stream outlives the dial, so r's context only covers the handshake.
	ctx, cancel := context.WithCancel(context.Background())
	stop := context.AfterFunc(r.Context(), cancel)
	pr, pw := io.Pipe()
	header := r.Header.Clone()
	for _, k := range []string{"Connection", "Upgrade", "Sec-Websocket-Key"} {
		header.Del(k)
	}
	header[":protocol"] = []string{"websocket"}
	resp, err := cc.RoundTrip((&http.Request{
		Method: http.MethodConnect, URL: r.URL, Host: r.Host, Header: header, Body: pr, ContentLength: -1,
	}).WithContext(ctx))
	if err != nil {
		cancel()
		if r.Context().Err() == nil && cc.CanTakeNewRequest() {
			err = fmt.Errorf("%w: %w", errNoH2WebSocket, err) // only this stream failed
		}
		return nil, err
	}
	if !stop() {
		resp.Body.Close()
		return nil, r.Context().Err()
	}
	if resp.StatusCode != http.StatusOK {
		cancel()
		resp.Body.Close()
		return nil, fmt.Errorf("%w: %s", errNoH2WebSocket, resp.Status)
	}

	resp.StatusCode = http.StatusSwitchingProtocols
	resp.Header.Set("Connection", "Upgrade")
	resp.Header.Set("Upgrade", "websocket")
	resp.Header.Set("Sec-WebSocket-Accept", acceptKey(r.Header.Get("Sec-WebSocket-Key")))
	resp.Body = &h2ClientStream{Reader: resp.Body, Writer: pw, close: func() {
		cancel()
		pw.CloseWithError(net.ErrClosed)
		raw.Close()
	}}
	return resp, nil
}

type h2ClientStream struct {
	io.Reader
	io.Writer
	close func()
}

func (s *h2ClientStream) Close() error { s.close(); return nil }

func acceptH2(w http.ResponseWriter, r *http.Request) (link, error) {
	r = r.Clone(r.Context())
	r.Method = http.MethodGet
	key := base64.StdEncoding.EncodeToString(make([]byte, 16)) // RFC 8441 has no key
	for k, v := range map[string]string{"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Key": key} {
		r.Header.Set(k, v)
	}
	r.ProtoMajor, r.ProtoMinor = 1, 1
	h := &h2Hijacker{ResponseWriter: w, body: r.Body}
	ws, err := websocket.Accept(h, r, nil)
	if err != nil {
		return nil, err
	}
	return newWSLink(ws, &h.conn, modeH2, false), nil
}

// h2Hijacker makes an extended CONNECT stream look like a hijackable HTTP/1.1
// connection that is being upgraded.
type h2Hijacker struct {
	http.ResponseWriter
	body io.ReadCloser
	conn corkedConn
}

func (h *h2Hijacker) WriteHeader(code int) {
	if code == http.StatusSwitchingProtocols {
		for _, k := range []string{"Connection", "Upgrade", "Sec-WebSocket-Accept"} {
			h.Header().Del(k)
		}
		code = http.StatusOK
	}
	h.ResponseWriter.WriteHeader(code)
}

func (h *h2Hijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	rc := http.NewResponseController(h.ResponseWriter)
	if err := rc.Flush(); err != nil {
		return nil, nil, err
	}
	h.conn.rwc = &h2ServerStream{w: h.ResponseWriter, body: h.body, rc: rc}
	return &h.conn, bufio.NewReadWriter(bufio.NewReader(&h.conn), bufio.NewWriter(&h.conn)), nil
}

type h2ServerStream struct {
	w    http.ResponseWriter
	body io.ReadCloser
	rc   *http.ResponseController
}

func (s *h2ServerStream) Read(p []byte) (int, error) { return s.body.Read(p) }

func (s *h2ServerStream) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if err == nil {
		err = s.rc.Flush()
	}
	return n, err
}

// Close unblocks Read and Write; the stream itself ends when the handler returns.
func (s *h2ServerStream) Close() error {
	past := time.Unix(1, 0)
	return errors.Join(s.rc.SetReadDeadline(past), s.rc.SetWriteDeadline(past))
}

func acceptKey(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

// ---- shared by h2 and h3 ----

func (b *Bind) clientTLS(u *url.URL, alpn ...string) *tls.Config {
	cfg := b.opts.TLSConfig.Clone()
	if cfg == nil {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		cfg.ServerName = u.Hostname()
	}
	cfg.NextProtos = alpn
	return cfg
}

func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// acceptor returns the function that accepts r's kind of tunnel, or nil.
func acceptor(r *http.Request) func(http.ResponseWriter, *http.Request) (link, error) {
	connect := r.Method == http.MethodConnect
	switch {
	case r.ProtoMajor == 3 || isWebTransport(r):
		if connect && isWebTransport(r) {
			return acceptH3
		}
	case r.ProtoMajor == 2:
		if connect && r.Header.Get(":protocol") == "websocket" {
			return acceptH2
		}
	case strings.EqualFold(r.Header.Get("Upgrade"), "websocket"):
		return acceptH1
	}
	return nil
}
