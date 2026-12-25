package httpbind

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/K4NAgod/wsguard/httpbind/internal/xconnect"
	"github.com/coder/websocket"
	"golang.org/x/net/http2"
)

// pingInterval is below the 60s and 100s idle limits common in proxies.
const pingInterval = 25 * time.Second

func init() { xconnect.Restore() }

// batchProtocol is the WebSocket subprotocol in which a message carries one or more
// datagrams, each after its length in two bytes, big endian. That saves much of the
// work per message. A peer that does not know it gets one datagram per message.
const batchProtocol = "batch"

// poolProtocol is batchProtocol with a server that takes more connections for the
// same client. The client names itself in clientHeader, with a random ID that is
// new for each first connection. The others have joinProtocol and the same ID, and
// end with the first.
const (
	poolProtocol = "pool"
	joinProtocol = "join"
	clientHeader = "Wsguard-Client"
)

var serverProtocols = []string{poolProtocol, batchProtocol, joinProtocol}

// protocols returns the subprotocols and headers of a client's first connection, or
// of one that joins the client with the ID join.
func (b *Bind) protocols(join string) ([]string, http.Header) {
	h := b.requestHeader()
	if join != "" {
		h.Set(clientHeader, join)
		return []string{joinProtocol}, h
	}
	h.Set(clientHeader, rand.Text())
	return []string{poolProtocol, batchProtocol}, h
}

// wsLink carries datagrams in binary WebSocket messages.
type wsLink struct {
	ws     *websocket.Conn
	conn   *corkedConn // below ws
	m      mode
	cancel context.CancelFunc // stops the pinger

	client  string       // the client's ID, if more connections may join this one
	batched bool         // speaks batchProtocol, or one based on it
	out     []byte       // used by send only
	in      bytes.Buffer // used by recv only: rest of the last message
}

// newWSLink takes the header of the client's request.
func newWSLink(ws *websocket.Conn, conn *corkedConn, m mode, h http.Header, ping bool) *wsLink {
	ws.SetReadLimit(maxDatagram)
	ctx, cancel := context.WithCancel(context.Background())
	l := &wsLink{ws: ws, conn: conn, m: m, cancel: cancel, batched: ws.Subprotocol() != ""}
	if ws.Subprotocol() == poolProtocol {
		l.client = h.Get(clientHeader)
	}
	if l.batched {
		ws.SetReadLimit(maxBatch)
	}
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
	if l.batched {
		l.out = l.out[:0]
		for _, d := range batch {
			l.out = binary.BigEndian.AppendUint16(l.out, uint16(d.n))
			l.out = append(l.out, d.bytes()...)
		}
		if len(batch) > 0 {
			if err := l.ws.Write(ctx, websocket.MessageBinary, l.out); err != nil {
				return err
			}
		}
		return l.conn.uncork()
	}
	for _, d := range batch {
		if err := l.ws.Write(ctx, websocket.MessageBinary, d.bytes()); err != nil {
			return err
		}
	}
	return l.conn.uncork()
}

func (l *wsLink) recv(ctx context.Context) (datagram, error) {
	for {
		for l.in.Len() > 0 {
			n := l.in.Len()
			if l.batched {
				if n < 2 {
					return datagram{}, errMalformedBatch
				}
				n = int(binary.BigEndian.Uint16(l.in.Next(2)))
			}
			if n > l.in.Len() {
				return datagram{}, errMalformedBatch
			}
			if n > 0 {
				return copyDatagram(l.in.Next(n)), nil
			}
		}
		typ, r, err := l.ws.Reader(ctx)
		if err != nil {
			return datagram{}, err
		}
		l.in.Reset()
		if _, err := l.in.ReadFrom(r); err != nil {
			return datagram{}, err
		}
		if typ != websocket.MessageBinary {
			l.in.Reset()
		}
	}
}

var errMalformedBatch = errors.New("httpbind: malformed batch")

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
	l, h2Err := b.dialH2(ctx, u, "")
	if !errors.Is(h2Err, errNoH2WebSocket) {
		return l, h2Err
	}
	l, h1Err := b.dialH1(ctx, u, "")
	if h1Err != nil {
		return nil, errors.Join(h2Err, fmt.Errorf("HTTP/1.1: %w", h1Err))
	}
	return l, nil
}

// errNoH2WebSocket means that a working HTTP server refused RFC 8441.
var errNoH2WebSocket = errors.New("no WebSocket over HTTP/2")

// ---- HTTP/1.1 (RFC 6455) ----

func (b *Bind) dialH1(ctx context.Context, u *url.URL, join string) (link, error) {
	protocols, header := b.protocols(join)
	tr := &http.Transport{
		DialContext:     b.opts.DialTCP,
		TLSClientConfig: b.clientTLS(u, "http/1.1"),
	}
	c := &corkedConn{}
	ws, _, err := websocket.Dial(ctx, "wss://"+u.Host+u.RequestURI(), &websocket.DialOptions{
		HTTPClient:   &http.Client{Transport: corkedTransport{tr, c}},
		HTTPHeader:   header,
		Subprotocols: protocols,
	})
	if err != nil {
		return nil, err
	}
	return newWSLink(ws, c, modeH1, header, true), nil
}

func acceptH1(w http.ResponseWriter, r *http.Request) (link, error) {
	h := &corkedHijacker{ResponseWriter: w}
	ws, err := websocket.Accept(h, r, &websocket.AcceptOptions{Subprotocols: serverProtocols})
	if err != nil {
		return nil, err
	}
	return newWSLink(ws, &h.conn, modeH1, r.Header, false), nil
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

func (b *Bind) dialH2(ctx context.Context, u *url.URL, join string) (link, error) {
	protocols, header := b.protocols(join)
	hu := *u
	hu.Scheme = "https"
	c := &corkedConn{}
	ws, _, err := websocket.Dial(ctx, hu.String(), &websocket.DialOptions{
		HTTPClient:   &http.Client{Transport: corkedTransport{h2Upgrader{b}, c}},
		HTTPHeader:   header,
		Subprotocols: protocols,
	})
	if err != nil {
		return nil, err
	}
	return newWSLink(ws, c, modeH2, header, true), nil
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
	str, header, err := openH2Stream(r.Context(), h2Conn{nc, raw}, r.URL.Host, r.URL.RequestURI(), r.Header)
	if err != nil {
		return nil, err
	}
	header.Set("Connection", "Upgrade")
	header.Set("Upgrade", "websocket")
	header.Set("Sec-WebSocket-Accept", acceptKey(r.Header.Get("Sec-WebSocket-Key")))
	return &http.Response{StatusCode: http.StatusSwitchingProtocols, Header: header, Body: str, Request: r}, nil
}

// h2Conn closes the TCP connection at once; tls.Conn.Close may wait to send an alert.
type h2Conn struct {
	net.Conn
	raw net.Conn
}

func (c h2Conn) Close() error { return c.raw.Close() }

func acceptH2(w http.ResponseWriter, r *http.Request) (link, error) {
	r = r.Clone(r.Context())
	r.Method = http.MethodGet
	key := base64.StdEncoding.EncodeToString(make([]byte, 16)) // RFC 8441 has no key
	for k, v := range map[string]string{"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Key": key} {
		r.Header.Set(k, v)
	}
	r.ProtoMajor, r.ProtoMinor = 1, 1
	h := &h2Hijacker{ResponseWriter: w, body: r.Body}
	ws, err := websocket.Accept(h, r, &websocket.AcceptOptions{Subprotocols: serverProtocols})
	if err != nil {
		return nil, err
	}
	return newWSLink(ws, &h.conn, modeH2, r.Header, false), nil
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

type acceptFunc func(http.ResponseWriter, *http.Request) (link, error)

// acceptor returns the function that accepts r's kind of tunnel, or nil.
func acceptor(r *http.Request) acceptFunc {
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
