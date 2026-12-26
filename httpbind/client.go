package httpbind

import (
	"context"
	"errors"
	"fmt"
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

// session is a link in use by a client's lane.
type session struct {
	link
	ctx    context.Context
	cancel context.CancelFunc
}

func (e *lane) start(g *generation, l link) *session {
	s := &session{link: l}
	s.ctx, s.cancel = context.WithCancel(g.ctx)
	go func() {
		defer s.cancel()
		readLoop(s.ctx, l, g, e.endpoint)
	}()
	return s
}

// runClient keeps e connected and writes queued datagrams, until g is closed. It
// starts when there is first something to send. From then on it redials at once
// when a connection is lost, since the server cannot reach this side otherwise.
func (e *lane) runClient(b *Bind, g *generation) {
	h3Down := false // the last h3 attempt failed; do not wait for the next
	backoff := time.Duration(0)
	for g.ctx.Err() == nil {
		l, pending, err := b.connect(g.ctx, e, h3Down)
		if err == nil {
			b.opts.Logf("%s: connected via %s", e.label, l.mode())
			start := time.Now()
			if !e.first {
				e.attach(e)
			}
			h3Down = e.runSession(b, g, l, pending)
			if !e.first {
				e.detach(e)
			}
			if time.Since(start) >= maxBackoff {
				backoff = 0
				continue
			}
		}
		backoff = min(max(backoff*2, minBackoff), maxBackoff)
		if err != nil && g.ctx.Err() == nil {
			b.opts.Logf("%s: %v; retrying in %v", e.label, err, backoff)
		}
		e.discard(g.ctx, backoff)
	}
}

// runSession uses l, and whatever better link is found to replace it, until the
// connection is lost. It reports whether h3 was unavailable at the end.
func (e *lane) runSession(b *Bind, g *generation, l link, pending *attempt) (h3Down bool) {
	cur := e.start(g, l)
	defer func() { cur.cancel() }()
	better := b.findPath(g, e, cur, 0)
	if e.mode == modeAuto && l.mode() != modeH3 {
		h3Down = true
		better = b.probeH3(g, e, cur, pending)
	}
	if err := e.takeOver(cur); err != nil {
		return h3Down
	}
	if b.opts.Connected != nil && e.first {
		// A handshake from before would make the server ignore the new one, as
		// WireGuard limits how fast they may follow each other.
		e.discardControl()
		b.opts.Connected(e.name, false)
	}
	for {
		var err error
		select {
		case <-cur.ctx.Done():
			return h3Down
		case s := <-better:
			if s.mode() != cur.mode() {
				b.opts.Logf("%s: moved from %s to %s", e.label, cur.mode(), s.mode())
			}
			time.AfterFunc(retireDelay, cur.cancel)
			cur, better, h3Down = s, b.findPath(g, e, s, b.opts.ProbeInterval), false
			err = e.takeOver(cur)
			if b.opts.Connected != nil && e.first {
				b.opts.Connected(e.name, true)
			}
		case d := <-e.control:
			err = e.sendQueued(cur.ctx, cur, d)
		case <-e.data.ready:
			err = e.sendQueued(cur.ctx, cur)
		}
		if err != nil {
			return h3Down
		}
	}
}

// takeOver makes the server use s for this lane. Without an ID, WireGuard's own
// messages do that.
func (e *lane) takeOver(s *session) error {
	if e.id == "" {
		return nil
	}
	return e.sendQueued(s.ctx, s, copyDatagram(nil))
}

func (e *lane) discardControl() {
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
func (e *lane) discard(ctx context.Context, wait time.Duration) {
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
		case <-e.data.ready:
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

func (b *Bind) attempt(ctx context.Context, e *lane, m mode) *attempt {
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

func (b *Bind) dial(ctx context.Context, e *lane, m mode) (link, error) {
	switch m {
	case modeH3:
		return b.dialH3(ctx, e.url)
	case modeH2:
		return b.dialWebSocket(ctx, e)
	default:
		return b.dialH1(ctx, e)
	}
}

// connect establishes a link. In auto mode it gives h3 a head start and takes the
// first of h3 and h2 to succeed; if that is h2 while h3 is still being tried, the
// h3 attempt is returned too.
func (b *Bind) connect(ctx context.Context, e *lane, h3Down bool) (link, *attempt, error) {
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

// probeH3 tries h3 until it works or cur, the h2 session, has ended. pending is an
// attempt already under way, or nil.
func (b *Bind) probeH3(g *generation, e *lane, cur *session, pending *attempt) <-chan *session {
	out := make(chan *session)
	ctx := cur.ctx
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
			s := e.start(g, r.link)
			select {
			case out <- s:
			case <-ctx.Done():
				s.cancel()
			}
			return
		}
	}()
	return out
}
