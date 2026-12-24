package httpbind

import (
	"math"
	"time"
)

const (
	codelTarget   = 20 * time.Millisecond
	codelInterval = 200 * time.Millisecond // about the longest usual round trip
)

// codel decides which packets to drop from a send queue (CoDel, RFC 8289). A queue
// that is long only for a moment passes untouched: at the start of a transfer the
// link's congestion window lags behind that of the TCP inside the tunnel, and
// losing that burst would cost the latter many round trips. A queue that stays
// long gets one drop at a time, slowly more often, until senders slow down.
type codel struct {
	above    time.Time // when the delay was first seen above the target, or zero
	dropping bool
	next     time.Time // when to drop next, while dropping
	count    int       // drops since dropping began
}

// drop reports whether to drop a packet that leaves the queue now after waiting
// for delay, with queued packets behind it.
func (c *codel) drop(now time.Time, delay time.Duration, queued int) bool {
	if delay < codelTarget || queued == 0 {
		c.above, c.dropping = time.Time{}, false
		return false
	}
	switch {
	case c.above.IsZero():
		c.above = now
		return false
	case c.dropping:
		if now.Before(c.next) {
			return false
		}
		c.count++
		c.next = c.next.Add(c.spacing())
		return true
	case now.Sub(c.above) < codelInterval:
		return false
	}
	// If dropping stopped only recently, resume near the rate that worked.
	if c.count > 2 && now.Sub(c.next) < 16*codelInterval {
		c.count -= 2
	} else {
		c.count = 1
	}
	c.dropping = true
	c.next = now.Add(c.spacing())
	return true
}

func (c *codel) spacing() time.Duration {
	return time.Duration(float64(codelInterval) / math.Sqrt(float64(c.count)))
}
