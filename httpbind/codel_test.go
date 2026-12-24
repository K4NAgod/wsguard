package httpbind

import (
	"testing"
	"time"
)

func TestCodel(t *testing.T) {
	const step = time.Millisecond
	now := time.Now()
	// run dequeues one packet per ms for d, each after the given delay.
	run := func(c *codel, d, delay time.Duration, queued int) (drops int) {
		for range d / step {
			now = now.Add(step)
			if c.drop(now, delay, queued) {
				drops++
			}
		}
		return
	}

	var c codel
	if n := run(&c, codelInterval-step, time.Second, 4000); n != 0 {
		t.Errorf("dropped %d packets of a short burst", n)
	}
	if n := run(&c, time.Second, codelTarget-1, 100); n != 0 {
		t.Errorf("dropped %d packets below the target delay", n)
	}
	if n := run(&c, 10*time.Second, time.Hour, 0); n != 0 {
		t.Errorf("dropped the last packet in the queue %d times", n)
	}

	first := run(&c, time.Second, time.Second, 100)
	if first < 2 || first > 20 {
		t.Errorf("%d drops in the first second of a standing queue, want a few", first)
	}
	if later := run(&c, time.Second, time.Second, 100); later <= first {
		t.Errorf("drops did not become more frequent: %d, then %d", first, later)
	}
	if n := run(&c, step, 0, 100); n != 0 || c.dropping {
		t.Error("still dropping after the queue drained")
	}
}
