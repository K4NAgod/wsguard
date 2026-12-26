package httpbind_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/httpbind"
)

// path is a way through the network.
type path struct {
	delay atomic.Int64 // from the client to the server, in ms
	loss  float64      // part of the writes that TCP has to repeat
	bytes atomic.Int64 // in both directions
	conns atomic.Int64 // opened so far
}

func newPath(delay int64, loss float64) *path {
	p := &path{loss: loss}
	p.delay.Store(delay)
	return p
}

// router sends each new connection along the next path, over and over.
type router struct {
	paths []*path
	next  atomic.Int64
}

func (r *router) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	nc, err := new(net.Dialer).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	p := r.paths[int(r.next.Add(1)-1)%len(r.paths)]
	p.conns.Add(1)
	c := &pathConn{Conn: nc, path: p, queue: make(chan delayed, 1<<14), closed: make(chan struct{})}
	go c.forward()
	return c, nil
}

type pathConn struct {
	net.Conn
	path   *path
	queue  chan delayed
	once   sync.Once
	closed chan struct{}
}

type delayed struct {
	data []byte
	at   time.Time
}

func (c *pathConn) Write(p []byte) (int, error) {
	c.path.bytes.Add(int64(len(p)))
	d := time.Duration(c.path.delay.Load()) * time.Millisecond
	if rand.Float64() < c.path.loss {
		d += 250 * time.Millisecond
	}
	select {
	case c.queue <- delayed{append([]byte(nil), p...), time.Now().Add(d)}:
		return len(p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *pathConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.path.bytes.Add(int64(n))
	return n, err
}

func (c *pathConn) forward() {
	for {
		select {
		case d := <-c.queue:
			time.Sleep(time.Until(d.at))
			c.Conn.Write(d.data)
		case <-c.closed:
			return
		}
	}
}

func (c *pathConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// uses checks that the tunnel's data takes only path p, both ways.
func (e *env) uses(t *testing.T, r *router, p *path) {
	t.Helper()
	const size = 256 << 10
	before := make([]int64, len(r.paths))
	for i, q := range r.paths {
		before[i] = q.bytes.Load()
	}
	for range 4 {
		echo(t, e.dial(t), size)
	}
	for i, q := range r.paths {
		n := q.bytes.Load() - before[i]
		if q == p && n < 8*size || q != p && n > size/4 {
			t.Errorf("path %d carried %d bytes", i, n)
		}
	}
}

// ping sends something every few milliseconds, like a game, until stop is called.
// That returns the longest time for an answer.
func (e *env) ping(t *testing.T) (stop func() time.Duration) {
	c := e.dial(t)
	done, result := make(chan struct{}), make(chan time.Duration)
	go func() {
		var longest time.Duration
		defer func() { result <- longest }()
		for {
			start := time.Now()
			echo(t, c, 128)
			longest = max(longest, time.Since(start))
			select {
			case <-done:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	return func() time.Duration { close(done); return <-result }
}

func TestFindPath(t *testing.T) {
	for _, tc := range []struct {
		scheme string
		lanes  int
	}{{"wss", 1}, {"h2", 1}, {"wss", 3}, {"h2", 3}} {
		t.Run(fmt.Sprint(tc.scheme, tc.lanes), func(t *testing.T) {
			t.Parallel()
			fast := newPath(5, 0)
			r := &router{}
			for range tc.lanes {
				r.paths = append(r.paths, newPath(60, 0))
			}
			r.paths = append(r.paths, newPath(40, 0), fast, newPath(60, 0))
			e := setupDial(t, tc.scheme, httpbind.Options{Connections: tc.lanes, TryPaths: 1, DialTCP: r.dial})
			stop := e.ping(t)
			before := handshake(t, e.Pair)
			for i := range tc.lanes {
				name := "/: moving"
				if i > 0 {
					name = fmt.Sprintf("/ (%d): moving", i+1)
				}
				e.log.wait(name+" to a faster path", 20*time.Second)
			}
			// Each connection in use was compared with more than eight others.
			if n := r.next.Load(); n != int64(tc.lanes*(1+9)) {
				t.Errorf("opened %d connections", n)
			}
			time.Sleep(200 * time.Millisecond)
			e.uses(t, r, fast)
			longest := stop()
			t.Logf("longest answer while moving: %v", longest)
			if longest > 180*time.Millisecond { // a lost packet takes at least 200 ms
				t.Error("moving was not seamless")
			}
			if after := handshake(t, e.Pair); after != before {
				t.Errorf("handshake repeated: %s -> %s", before, after)
			}
		})
	}
}

// A path with losses is worse than one that is a little longer.
func TestFindPathWithoutLoss(t *testing.T) {
	t.Parallel()
	good := newPath(15, 0)
	r := &router{paths: []*path{newPath(10, 0.2), good}}
	e := setupDial(t, "wss", httpbind.Options{TryPaths: 1, DialTCP: r.dial})
	echo(t, e.dial(t), 16)
	e.log.wait("moving", 20*time.Second)
	e.uses(t, r, good)
}

// Without a reason to move, everything stays. If the path gets worse, that is noticed.
func TestPathGetsWorse(t *testing.T) {
	t.Parallel()
	first, second := newPath(20, 0), newPath(21, 0)
	r := &router{paths: []*path{first, second}}
	e := setupDial(t, "wss", httpbind.Options{TryPaths: 1, DialTCP: r.dial, ProbeInterval: 500 * time.Millisecond})
	echo(t, e.dial(t), 16)
	e.log.wait("keeping the path", 20*time.Second)
	e.uses(t, r, first)
	first.delay.Store(80)
	e.log.wait("moving", 30*time.Second)
	e.uses(t, r, second)
}

// The tunnel's own traffic makes the connection in use look slow. That must not
// count, but the search has to go on afterwards.
func TestBusyPathStays(t *testing.T) {
	t.Parallel()
	slow, fast := newPath(20, 0), newPath(2, 0)
	r := &router{paths: []*path{slow, fast}}
	e := setupDial(t, "wss", httpbind.Options{TryPaths: 1, DialTCP: r.dial, ProbeInterval: 200 * time.Millisecond})
	c := e.dial(t)
	for end := time.Now().Add(12 * time.Second); time.Now().Before(end); {
		echo(t, c, 256<<10)
	}
	if fast.conns.Load() == 0 {
		t.Error("did not try the other path")
	}
	e.log.mu.Lock()
	for _, s := range e.log.s {
		t.Log(s)
	}
	n := len(e.log.s)
	e.log.mu.Unlock()
	if n != 1 {
		t.Error("compared the paths while busy")
	}
	e.log.wait("moving", 20*time.Second)
	e.uses(t, r, fast)
}
