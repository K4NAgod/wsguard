package httpbind

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

type mode int

const (
	modeAuto mode = iota // h3, falling back to h2
	modeH3               // WebTransport over HTTP/3
	modeH2               // WebSocket over HTTP/2, or HTTP/1.1 where that is unavailable
	modeH1               // WebSocket over HTTP/1.1
)

var schemes = map[string]mode{"https": modeAuto, "h3": modeH3, "h2": modeH2, "wss": modeH1}

func (m mode) String() string { return [...]string{"auto", "h3", "h2", "http/1.1"}[m] }

// session is a link in use by a client endpoint.
type session struct {
	link
	ctx    context.Context
	cancel context.CancelFunc
}

func (e *endpoint) start(ctx context.Context, g *generation, l link) *session {
	s := &session{link: l}
	s.ctx, s.cancel = context.WithCancel(ctx)
	go func() {
		defer s.cancel()
		readLoop(s.ctx, l, g, e)
	}()
	return s
}

// runClient keeps e connected and writes queued datagrams, until g is closed. It
// starts when there is first something to send. From then on it redials at once
// when a connection is lost, since the server cannot reach this side otherwise.
func (e *endpoint) runClient(b *Bind, g *generation) {
	h3Down := false // the last h3 attempt failed; do not wait for the next
	backoff := time.Duration(0)
	for g.ctx.Err() == nil {
		l, pending, err := b.connect(g.ctx, e, h3Down)
		if err == nil {
			via := l.mode().String()
			if n := b.lanes(l); n > 1 {
				via += fmt.Sprintf(", %d connections", n)
			}
			b.opts.Logf("%s: connected via %s", e.name, via)
			start := time.Now()
			h3Down = e.runSession(b, g, l, pending)
			if time.Since(start) >= maxBackoff {
				backoff = 0
				continue
			}
		}
		backoff = min(max(backoff*2, minBackoff), maxBackoff)
		if err != nil && g.ctx.Err() == nil {
			b.opts.Logf("%s: %v; retrying in %v", e.name, err, backoff)
		}
		e.discard(g.ctx, backoff)
	}
}

// runSession uses l, and in auto mode any h3 link that can replace it, until the
// connection is lost. It reports whether h3 was unavailable at the end.
func (e *endpoint) runSession(b *Bind, g *generation, l link, pending *attempt) (h3Down bool) {
	ctx, cancel := context.WithCancel(g.ctx)
	var lanes sync.WaitGroup
	defer lanes.Wait()
	defer cancel()
	cur := e.start(ctx, g, l)
	var upgrade <-chan link // yields an h3 link while cur is an h2 fallback
	if e.mode == modeAuto && l.mode() != modeH3 {
		h3Down = true
		upgrade = b.probeH3(cur.ctx, e, pending)
	}
	if b.opts.Connected != nil {
		// A handshake from before would make the server ignore the new one, as
		// WireGuard limits how fast they may follow each other.
		e.discardControl()
		b.opts.Connected(e.name, false)
	}
	laneCtx, closeLanes := context.WithCancel(cur.ctx)
	defer closeLanes()
	linkCtx := cur.ctx
	for range b.lanes(l) - 1 {
		lanes.Go(func() { e.runLane(laneCtx, b, g, linkCtx, l.(*wsLink)) })
	}
	for {
		sendCtx, stop := context.WithCancel(cur.ctx)
		moved := make(chan link, 1)
		go func() {
			defer close(moved)
			select {
			case l := <-upgrade:
				moved <- l
				stop()
			case <-sendCtx.Done():
			}
		}()
		e.sendLoop(sendCtx, cur.ctx, cur, &e.data.lanes[0])
		stop()
		l, ok := <-moved
		if !ok {
			return h3Down
		}
		b.opts.Logf("%s: moved from %s to %s", e.name, cur.mode(), l.mode())
		closeLanes()
		time.AfterFunc(retireDelay, cur.cancel)
		cur, upgrade, h3Down = e.start(ctx, g, l), nil, false
		if b.opts.Connected != nil {
			b.opts.Connected(e.name, true)
		}
	}
}

// lanes returns how many connections to use when the first is l.
func (b *Bind) lanes(l link) int {
	if ws, ok := l.(*wsLink); ok && ws.client != "" {
		return b.opts.Connections
	}
	return 1
}

// runLane keeps one more connection to the server open besides first, until ctx is
// done. After that the connection still receives until linkCtx is done.
func (e *endpoint) runLane(ctx context.Context, b *Bind, g *generation, linkCtx context.Context, first *wsLink) {
	backoff := time.Duration(0)
	for ctx.Err() == nil {
		dctx, cancel := context.WithTimeout(ctx, dialTimeout)
		dial := b.dialH1
		if first.m == modeH2 {
			dial = b.dialH2
		}
		l, err := dial(dctx, e.url, first.client)
		cancel()
		if err == nil {
			start := time.Now()
			lane := e.data.openLane()
			s := e.start(linkCtx, g, l)
			sendCtx, stop := context.WithCancel(ctx)
			context.AfterFunc(s.ctx, stop)
			e.sendLoop(sendCtx, s.ctx, s, lane)
			stop()
			e.data.closeLane(lane)
			if ctx.Err() != nil {
				return
			}
			s.cancel()
			if time.Since(start) >= maxBackoff {
				backoff = 0
				continue
			}
		}
		backoff = min(max(backoff*2, minBackoff), maxBackoff)
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
	}
}

func (e *endpoint) discardControl() {
	for {
		select {
		case d := <-e.control:
			d.free()
		default:
			return
		}
	}
}

// discard drops what is queued for the given time.
func (e *endpoint) discard(ctx context.Context, wait time.Duration) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case d := <-e.control:
			d.free()
		case <-e.data.lanes[0].ready:
			e.data.clear()
		}
	}
}

type dialResult struct {
	link
	err error
}

// attempt is a dial in progress. Canceling it also disposes of a link that
// nobody received.
type attempt struct {
	result chan dialResult
	cancel context.CancelFunc
}

func (b *Bind) attempt(ctx context.Context, e *endpoint, m mode) *attempt {
	ctx, cancel := context.WithCancel(ctx)
	a := &attempt{result: make(chan dialResult), cancel: cancel}
	go func() {
		dctx, dcancel := context.WithTimeout(ctx, dialTimeout)
		defer dcancel()
		var r dialResult
		if r.link, r.err = b.dial(dctx, e, m); r.err != nil {
			r.err = fmt.Errorf("%s: %w", m, r.err)
		}
		select {
		case a.result <- r:
		case <-ctx.Done():
			if r.err == nil {
				r.link.close()
			}
		}
	}()
	return a
}

func (b *Bind) dial(ctx context.Context, e *endpoint, m mode) (link, error) {
	switch m {
	case modeH3:
		return b.dialH3(ctx, e.url)
	case modeH2:
		return b.dialWebSocket(ctx, e.url)
	default:
		return b.dialH1(ctx, e.url, "")
	}
}

// connect establishes a link. In auto mode it gives h3 a head start and takes the
// first of h3 and h2 to succeed; if that is h2 while h3 is still being tried, the
// h3 attempt is returned too.
func (b *Bind) connect(ctx context.Context, e *endpoint, h3Down bool) (link, *attempt, error) {
	if e.mode != modeAuto {
		ctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		l, err := b.dial(ctx, e, e.mode)
		return l, nil, err
	}

	delay := b.opts.FallbackDelay
	if h3Down {
		delay = 0
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()

	h3 := b.attempt(ctx, e, modeH3)
	var h2 *attempt
	var h3Result, h2Result <-chan dialResult = h3.result, nil
	startH2 := func() {
		if h2 == nil {
			h2 = b.attempt(ctx, e, modeH2)
			h2Result = h2.result
		}
	}
	var h3Err, h2Err error
	for {
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-timer.C:
			startH2()
		case r := <-h3Result:
			h3.cancel()
			if r.err == nil {
				if h2 != nil {
					h2.cancel()
				}
				return r.link, nil, nil
			}
			h3Err, h3Result = r.err, nil
			startH2()
		case r := <-h2Result:
			h2.cancel()
			if r.err == nil {
				if h3Err != nil {
					b.opts.Logf("%s: %v", e.name, h3Err)
					return r.link, nil, nil
				}
				return r.link, h3, nil
			}
			h2Err, h2Result = r.err, nil
		}
		if h3Err != nil && h2Err != nil {
			return nil, nil, errors.Join(h3Err, h2Err)
		}
	}
}

// probeH3 tries h3 until it works or ctx, the h2 session's context, is done.
// pending is an attempt already under way, or nil.
func (b *Bind) probeH3(ctx context.Context, e *endpoint, pending *attempt) <-chan link {
	out := make(chan link)
	go func() {
		a := pending
		for {
			if a == nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(b.opts.ProbeInterval):
				}
				a = b.attempt(ctx, e, modeH3)
			}
			var r dialResult
			select {
			case <-ctx.Done():
				a.cancel()
				return
			case r = <-a.result:
				a.cancel()
				a = nil
			}
			if r.err != nil {
				continue
			}
			select {
			case out <- r.link:
			case <-ctx.Done():
				r.link.close()
			}
			return
		}
	}()
	return out
}
