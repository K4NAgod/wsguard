// Package httpbind implements a wireguard-go conn.Bind that carries WireGuard
// datagrams over HTTP, in one of two modes:
//
//   - h3: a WebTransport session over HTTP/3. Datagrams travel in unreliable
//     QUIC DATAGRAM frames, so TCP inside the tunnel behaves as over UDP.
//   - h2: a WebSocket. It needs only TCP, at the price of TCP-over-TCP behaviour
//     when packets are lost. Like browsers, it uses an HTTP/2 stream (RFC 8441) if
//     the server or proxy it reaches announces support, and otherwise an HTTP/1.1
//     Upgrade (RFC 6455), which is what nginx and most CDNs can forward.
//
// An https:// endpoint uses h3 and falls back to h2 when h3 is slow or blocked;
// while on h2 it keeps probing h3 and moves over once that works. h3:// and h2://
// endpoints force a mode. wss:// skips the HTTP/2 attempt.
//
// Five properties shape the code:
//
//   - Send never blocks on the network. Each endpoint has bounded queues that
//     absorb bursts but drop packets while they stay long, so that TCP inside
//     the tunnel gets a loss signal instead of ever-growing delay. Connections
//     inside the tunnel take turns, see fairQueue. WireGuard's handshakes and
//     keepalives have a queue of their own, which goes first.
//   - A broken connection is not a broken tunnel. The WireGuard session outlives
//     the HTTP connection; the client redials by itself, and the server learns the
//     new path through normal WireGuard roaming when the client next sends. A
//     client should send at once, see Options.Connected.
//   - Several connections can share the load, see lane. A packet lost on one of
//     them does not hold up what travels on the others.
//   - A client can look for a faster path through the network, see findPath.
//   - Switching modes is the same thing as reconnecting, so it is seamless.
package httpbind

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/K4NAgod/wsguard/internal/flow"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	maxDatagram   = 65535
	smallDatagram = 2048 // holds a WireGuard packet at any usual MTU
	batchSize     = 128

	// A batch of queued datagrams that is handed to a link at once ends when it
	// has this many, or when another full one might not fit in a TLS record.
	sendBatch      = 128
	sendBatchBytes = 16<<10 - (MTU + 32) - 2*sendBatch - 64
	maxBatch       = sendBatchBytes + maxDatagram + 2*sendBatch // with the length of each

	controlQueueLen = 64
	maxConnections  = 8

	writeTimeout = 10 * time.Second
	dialTimeout  = 10 * time.Second
	minBackoff   = 250 * time.Millisecond
	maxBackoff   = 15 * time.Second

	// retireDelay is how long a replaced connection keeps receiving. The server
	// moves to the new one when the client next sends, which WireGuard's passive
	// keepalive guarantees within 10 seconds of receiving data.
	retireDelay = 15 * time.Second

	// MTU is the recommended tunnel MTU. Its full packets fit an h3 datagram once
	// QUIC has found that the path carries 1500 bytes. With a smaller one, routers
	// drop large UDP packets that must not be fragmented, and few games adapt to
	// that: Steam's network library sends up to 1328 bytes with headers.
	MTU = 1360

	// MaxMTU is the largest tunnel MTU that h3 can carry at all, in two datagrams.
	MaxMTU = 2500

	defaultQueueLen      = 4096
	defaultFallbackDelay = time.Second
	defaultProbeInterval = 2 * time.Minute
)

// Options configures a Bind. The zero value is usable.
type Options struct {
	// Token, if set, is sent by clients and required by servers as a bearer token.
	Token string
	// TLSConfig is used by clients.
	TLSConfig *tls.Config
	// QueueLen is the most packets that a per-endpoint send queue holds. How long
	// they wait is limited separately, see codel.
	QueueLen int
	// FallbackDelay is how long an https:// endpoint waits for h3 before also
	// trying h2.
	FallbackDelay time.Duration
	// ProbeInterval is how often h3 is retried while on h2, and how often a faster
	// path is looked for.
	ProbeInterval time.Duration
	// Connections is how many connections a client uses at once for an h2:// or
	// wss:// endpoint, at most 8, if the server supports it. The default is 1, which
	// is closest to plain WireGuard. See lane.
	Connections int
	// TryPaths is how many more connections, from 9 to 32, a client opens for a
	// moment for each one in use, to find a faster path for an h2:// or wss://
	// endpoint. The default is 0, which keeps the path of the first connection. See
	// findPath.
	TryPaths int
	// Logf receives connection state changes.
	Logf func(format string, args ...any)
	// Connected is called on clients after every connection to an endpoint, named
	// as it was configured. The server cannot reach the client before it has
	// received a WireGuard message on that connection, so this should send one: a
	// handshake, as the server may have restarted and lost the session, or any
	// message if moved is set, which means that a working connection was replaced.
	Connected func(endpoint string, moved bool)

	// Resolve, DialTCP and ListenUDP replace the operating system's name lookup and
	// sockets on clients. ListenUDP returns a socket for reaching server.
	Resolve   func(ctx context.Context, host string) ([]netip.Addr, error)
	DialTCP   func(ctx context.Context, network, addr string) (net.Conn, error)
	ListenUDP func(server netip.Addr) (net.PacketConn, error)
}

// Bind implements conn.Bind for both roles, and http.Handler for the server role.
type Bind struct {
	opts Options

	mu      sync.Mutex
	gen     *generation          // nil while closed
	clients map[string]*endpoint // server side: those with several connections, by ID
}

// generation is the state between one Open and the matching Close. WireGuard
// reopens its Bind whenever the device goes down and up.
type generation struct {
	ctx    context.Context
	cancel context.CancelFunc
	recv   chan datagram
}

type datagram struct {
	buf *[]byte
	n   int
	ep  *endpoint // set on received datagrams
	at  time.Time // set on queued datagrams: when they were queued
}

func (d datagram) bytes() []byte { return (*d.buf)[:d.n] }

func (d datagram) free() {
	if len(*d.buf) == maxDatagram {
		bufPool.Put(d.buf)
	} else {
		smallBufPool.Put(d.buf)
	}
}

// copyDatagram copies p into a buffer not much larger than needed, since a long
// queue may hold it.
func copyDatagram(p []byte) datagram {
	pool := &bufPool
	if len(p) <= smallDatagram {
		pool = &smallBufPool
	}
	buf := pool.Get().(*[]byte)
	return datagram{buf: buf, n: copy(*buf, p)}
}

// link is one established connection carrying datagrams.
type link interface {
	mode() mode
	// send sends datagrams in order. It may block. Any error means the link is dead.
	send(ctx context.Context, batch []datagram) error
	recv(ctx context.Context) (datagram, error)
	close()
}

var (
	_ conn.Bind     = (*Bind)(nil)
	_ http.Handler  = (*Bind)(nil)
	_ conn.Endpoint = (*endpoint)(nil)

	bufPool      = sync.Pool{New: func() any { b := make([]byte, maxDatagram); return &b }}
	smallBufPool = sync.Pool{New: func() any { b := make([]byte, smallDatagram); return &b }}
)

// New returns a closed Bind; wireguard-go opens it when the device comes up.
func New(opts Options) *Bind {
	if opts.QueueLen <= 0 {
		opts.QueueLen = defaultQueueLen
	}
	if opts.FallbackDelay <= 0 {
		opts.FallbackDelay = defaultFallbackDelay
	}
	if opts.ProbeInterval <= 0 {
		opts.ProbeInterval = defaultProbeInterval
	}
	opts.Connections = min(max(opts.Connections, 1), maxConnections)
	if opts.TryPaths > 0 {
		opts.TryPaths = min(max(opts.TryPaths, minTryPaths), maxTryPaths)
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	if opts.DialTCP == nil {
		opts.DialTCP = new(net.Dialer).DialContext
	}
	dial := opts.DialTCP
	opts.DialTCP = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err == nil {
			tuneTCP(c)
		}
		return c, err
	}
	if opts.Resolve == nil {
		opts.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if opts.ListenUDP == nil {
		opts.ListenUDP = func(netip.Addr) (net.PacketConn, error) { return net.ListenUDP("udp", nil) }
	}
	return &Bind{opts: opts, clients: map[string]*endpoint{}}
}

// Open implements conn.Bind. There is no port to listen on, so port is echoed.
func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.gen != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	g := &generation{recv: make(chan datagram, batchSize)}
	g.ctx, g.cancel = context.WithCancel(context.Background())
	b.gen = g
	return []conn.ReceiveFunc{g.receive}, port, nil
}

// Close implements conn.Bind. It drops every connection.
func (b *Bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.gen != nil {
		b.gen.cancel()
		b.gen = nil
	}
	return nil
}

func (b *Bind) SetMark(uint32) error { return nil }
func (b *Bind) BatchSize() int       { return batchSize }

func (b *Bind) current() *generation {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.gen
}

// ParseEndpoint implements conn.Bind.
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	m, ok := schemes[u.Scheme]
	if !ok || u.Hostname() == "" {
		return nil, errors.New("httpbind: endpoint must be an https, h3, h2 or wss URL")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return &endpoint{name: s, url: u, mode: m}, nil
}

// Send implements conn.Bind. It copies and queues, dropping when the queue is full.
func (b *Bind) Send(bufs [][]byte, cep conn.Endpoint) error {
	ep, ok := cep.(*endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	g := b.current()
	if g == nil {
		return net.ErrClosed
	}
	if ep.url != nil {
		ep.ensureClient(b, g)
	}
	lanes := ep.current()
	if len(lanes) == 0 {
		return net.ErrClosed // the client went away; it has to reconnect to us
	}
	now := time.Now()
	for _, p := range bufs {
		ep.traffic.Add(int64(len(p)))
		l := lanes[int(flow.Of(p)>>16)%len(lanes)] // the fair queue uses the lower bits
		d := copyDatagram(p)
		d.at = now
		if !isControl(p) {
			l.data.push(d, p)
			continue
		}
		select {
		case l.control <- d:
		default:
			d.free()
		}
	}
	return nil
}

func (g *generation) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	take := func(i int, d datagram) {
		sizes[i] = copy(packets[i], (*d.buf)[:d.n])
		eps[i] = d.ep
		d.free()
	}
	select {
	case <-g.ctx.Done():
		return 0, net.ErrClosed
	case d := <-g.recv:
		take(0, d)
	}
	n := 1
	for n < len(packets) {
		select {
		case d := <-g.recv:
			take(n, d)
			n++
		default:
			return n, nil
		}
	}
	return n, nil
}

// ServeHTTP accepts a client's WebTransport session or WebSocket, over any HTTP
// version, and serves it until it closes. Requests that are neither, or lack the
// token, get 404 so that the endpoint does not advertise itself.
func (b *Bind) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	accept := acceptor(r)
	if accept == nil || !b.authorized(r) {
		http.NotFound(w, r)
		return
	}
	g := b.current()
	if g == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	l, err := accept(w, r)
	if err != nil {
		b.opts.Logf("%s: %v", logAddr(r), err)
		return
	}
	ctx, cancel := context.WithCancel(g.ctx)
	defer cancel()
	defer context.AfterFunc(r.Context(), cancel)()
	// A client that looks for a faster path opens connections which it may not use.
	// It uses one from the first datagram on.
	d, err := l.recv(ctx)
	if err != nil {
		l.close()
		return
	}
	addr, _ := netip.ParseAddrPort(r.RemoteAddr)
	ln := &lane{
		endpoint:   &endpoint{addr: addr, mode: l.mode()},
		id:         r.Header.Get(laneHeader),
		sendQueues: b.newQueues(),
		cancel:     cancel,
	}
	defer b.join(ln)()
	b.opts.Logf("%s: connected via %s", logAddr(r), l.mode())
	sender := make(chan struct{})
	go func() {
		defer close(sender)
		defer cancel()
		for {
			var err error
			select {
			case <-ctx.Done():
				return
			case d := <-ln.control:
				err = ln.sendQueued(ctx, l, d)
			case <-ln.data.ready:
				err = ln.sendQueued(ctx, l)
			}
			if err != nil {
				return
			}
		}
	}()
	g.deliver(ctx, d, ln.endpoint)
	readLoop(ctx, l, g, ln.endpoint) // closes l, which ends a send in progress
	cancel()
	<-sender // w must not be used after the handler has returned
	b.opts.Logf("%s: disconnected", logAddr(r))
}

// join attaches l to the endpoint of its client, which is l's own if there is no
// other. The returned function detaches it.
func (b *Bind) join(l *lane) (leave func()) {
	client, _, _ := strings.Cut(l.id, ".")
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := b.clients[client]; e != nil {
		l.endpoint = e
	} else if client != "" {
		b.clients[client] = l.endpoint
	}
	l.attach(l)
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		l.detach(l)
		if len(l.current()) == 0 {
			delete(b.clients, client)
		}
	}
}

// logAddr is the client's address for log messages. Behind a proxy the port is
// unknown and set to 0, which is left out.
func logAddr(r *http.Request) string {
	if a, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && a.Port() == 0 {
		return a.Addr().String()
	}
	return r.RemoteAddr
}

func (b *Bind) authorized(r *http.Request) bool {
	return b.opts.Token == "" ||
		subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+b.opts.Token)) == 1
}

func (b *Bind) requestHeader() http.Header {
	h := http.Header{}
	if b.opts.Token != "" {
		h.Set("Authorization", "Bearer "+b.opts.Token)
	}
	return h
}

// sendQueues hold what waits to be sent on a lane. Only one goroutine sends.
type sendQueues struct {
	control chan datagram
	data    *fairQueue
}

func (b *Bind) newQueues() sendQueues {
	return sendQueues{control: make(chan datagram, controlQueueLen), data: newFairQueue(b.opts.QueueLen)}
}

// isControl reports whether a message is WireGuard's own: a handshake or a
// keepalive. These go first, so that a long queue does not end the session. Small
// data packets must not: they would overtake others of the same connection inside
// the tunnel, and with traffic both ways that can stall its TCP (seen with gVisor).
func isControl(p []byte) bool {
	const handshakeInitiation, cookieReply, keepaliveSize = 1, 3, 32
	return p[0] >= handshakeInitiation && p[0] <= cookieReply || len(p) == keepaliveSize
}

// sendQueued sends first, which came from q.control, and whatever else is already
// queued, except the data that AQM drops. It does not wait for more, so batching
// costs no latency. To be called without first when q.data is ready.
func (q *sendQueues) sendQueued(ctx context.Context, l link, first ...datagram) error {
	batch, size := make([]datagram, 0, sendBatch), 0
	add := func(d datagram) {
		batch = append(batch, d)
		size += d.n
	}
	for _, d := range first {
		add(d)
	}
	for more := true; more && len(batch) < sendBatch && size < sendBatchBytes; {
		select {
		case d := <-q.control:
			add(d)
		default:
			more = false
		}
	}
	// If there is more data than fits, this makes q.data ready again.
	batch = q.data.pop(batch, size, time.Now())
	if len(batch) == 0 {
		return nil
	}
	err := l.send(ctx, batch)
	for _, d := range batch {
		d.free()
	}
	return err
}

// readLoop delivers datagrams to g until the link fails, then closes it.
// Blocking on a full g.recv is intended: h2 turns it into backpressure, and h3
// drops in quic-go's bounded receive queue.
func readLoop(ctx context.Context, l link, g *generation, ep *endpoint) {
	defer l.close()
	for {
		d, err := l.recv(ctx)
		if err != nil || !g.deliver(ctx, d, ep) {
			return
		}
	}
}

func (g *generation) deliver(ctx context.Context, d datagram, ep *endpoint) bool {
	ep.traffic.Add(int64(d.n))
	d.ep = ep
	select {
	case g.recv <- d:
		return true
	case <-ctx.Done():
		d.free()
		return false
	}
}

// endpoint is a peer's address: a URL to dial (client side) or a client that is
// connected (server side, url == nil).
type endpoint struct {
	name string // as configured
	url  *url.URL
	addr netip.AddrPort
	mode mode

	mu    sync.Mutex
	lanes []*lane     // those in use; never changed in place
	gen   *generation // client side: generation whose lanes run

	traffic atomic.Int64 // bytes in both directions
	probing sync.Mutex   // client side: its lanes look for paths one at a time
}

// lane is one of the HTTP connections of an endpoint. Each works as if it were the
// only one, with queues of its own. The connections inside the tunnel are spread
// over the lanes by their hash, so each keeps its order, and waits for the
// retransmission of lost packets only on its lane.
//
// The client's first lane is always in use, the others while they are connected. The
// client tells the server an ID for itself and the lane, so that one that reconnects
// takes the place of the old one. That one stays open for a while, since what is on
// its way there would be lost.
type lane struct {
	*endpoint
	label string // client side: for log messages
	first bool   // client side
	id    string // "client.lane", or empty if there is only one
	sendQueues
	cancel context.CancelFunc // server side: closes the connection
}

func (e *endpoint) current() []*lane {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lanes
}

// attach puts l in use, in place of an older lane with the same ID, if any.
func (e *endpoint) attach(l *lane) {
	e.mu.Lock()
	defer e.mu.Unlock()
	lanes := []*lane{l}
	for _, o := range e.lanes {
		if o.id != l.id {
			lanes = append(lanes, o)
		} else {
			time.AfterFunc(retireDelay, o.cancel)
		}
	}
	e.lanes = lanes
}

func (e *endpoint) detach(l *lane) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lanes = slices.DeleteFunc(slices.Clone(e.lanes), func(o *lane) bool { return o == l })
}

func (e *endpoint) ClearSrc()           {}
func (e *endpoint) SrcToString() string { return "" }
func (e *endpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e *endpoint) DstIP() netip.Addr   { return e.addr.Addr() }

func (e *endpoint) DstToString() string {
	if e.url != nil {
		return e.name
	}
	return e.addr.String()
}

func (e *endpoint) DstToBytes() []byte {
	if e.url != nil {
		return []byte(e.name)
	}
	b, _ := e.addr.MarshalBinary()
	return b
}

func (e *endpoint) ensureClient(b *Bind, g *generation) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.gen != g {
		e.gen = g
		n := b.opts.Connections
		if (n > 1 || b.opts.TryPaths > 0) && e.mode != modeH2 && e.mode != modeH1 {
			b.opts.Logf("%s: ignoring Connections and TryPaths, which need h2:// or wss://", e.name)
			n = 1
		}
		client := rand.Text()
		for i := range n {
			l := &lane{endpoint: e, label: e.name, sendQueues: b.newQueues()}
			if n > 1 {
				l.id = fmt.Sprintf("%s.%d", client, i)
			}
			if i == 0 {
				l.first = true
				e.lanes = []*lane{l}
			} else {
				l.label = fmt.Sprintf("%s (%d)", e.name, i+1)
			}
			go l.runClient(b, g)
		}
	}
}
