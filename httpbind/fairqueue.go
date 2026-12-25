package httpbind

import (
	"encoding/binary"
	"sync"
	"time"

	"github.com/K4NAgod/wsguard/internal/flow"
)

const (
	flowQueues  = 1024
	flowQuantum = MTU + 32 // bytes that a flow may send per round: a full packet
	maxOverflow = 64       // most packets to drop at once when the queue is full

	// A WireGuard receiver rejects messages that more than this many later ones
	// have overtaken. Its window is 8128.
	maxOvertaken = 8000
)

// fairQueue is a queue in which the connections inside the tunnel take turns
// (FQ-CoDel, RFC 8290), so that a download delays only itself. A connection that
// has nothing queued goes ahead of those that do: a new one, or one that sends
// little, like a game. The order within a connection never changes. Connections
// are told apart by a hash, see package flow; those that share one share a turn.
type fairQueue struct {
	ready chan struct{} // holds a value if the queue may not be empty

	mu      sync.Mutex
	limit   int
	n       int
	flows   [flowQueues]flowQueue
	entries []entry // queued ones, and a list of free ones
	free    int32
	fresh   flowList // flows in their first round
	old     flowList

	receiver uint32 // WireGuard session of the last datagram that left
	latest   uint64 // its highest counter so far
}

type entry struct {
	datagram
	next int32 // index in entries + 1, or 0
}

type flowQueue struct {
	head, tail int32 // like entry.next
	n, bytes   int
	credit     int
	active     bool // in fresh or old
	next       *flowQueue
	aqm        codel
}

type flowList struct{ head, tail *flowQueue }

func (l *flowList) push(f *flowQueue) {
	f.next = nil
	if l.head == nil {
		l.head = f
	} else {
		l.tail.next = f
	}
	l.tail = f
}

func (l *flowList) pop() {
	l.head = l.head.next
}

func newFairQueue(limit int) *fairQueue {
	return &fairQueue{ready: make(chan struct{}, 1), limit: limit}
}

func (q *fairQueue) signal() {
	select {
	case q.ready <- struct{}{}:
	default:
	}
}

// push queues d, which was copied from the message p.
func (q *fairQueue) push(d datagram, p []byte) {
	f := &q.flows[flow.Of(p)%flowQueues]
	q.mu.Lock()
	i := q.free
	if i != 0 {
		q.free = q.entries[i-1].next
		q.entries[i-1] = entry{datagram: d}
	} else {
		q.entries = append(q.entries, entry{datagram: d})
		i = int32(len(q.entries))
	}
	if f.n == 0 {
		f.head = i
	} else {
		q.entries[f.tail-1].next = i
	}
	f.tail = i
	f.n++
	f.bytes += d.n
	q.n++
	if !f.active {
		f.active, f.credit = true, flowQuantum
		q.fresh.push(f)
	}
	if q.n > q.limit {
		q.overflow()
	}
	q.mu.Unlock()
	q.signal()
}

func (q *fairQueue) take(f *flowQueue) datagram {
	i := f.head
	e := &q.entries[i-1]
	d := e.datagram
	f.head = e.next
	*e = entry{next: q.free}
	q.free = i
	f.n--
	f.bytes -= d.n
	q.n--
	return d
}

// overflow drops the oldest packets of the flow that has most queued.
func (q *fairQueue) overflow() {
	most := &q.flows[0]
	for i := range q.flows {
		if q.flows[i].bytes > most.bytes {
			most = &q.flows[i]
		}
	}
	for range min(maxOverflow, (most.n+1)/2) {
		q.take(most).free()
	}
}

// pop appends queued datagrams to batch, which has size bytes, until that is full.
func (q *fairQueue) pop(batch []datagram, size int, now time.Time) []datagram {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(batch) < sendBatch && size < sendBatchBytes {
		d, ok := q.next(now)
		if !ok {
			return batch
		}
		batch = append(batch, d)
		size += d.n
	}
	if q.n > 0 {
		q.signal()
	}
	return batch
}

func (q *fairQueue) next(now time.Time) (datagram, bool) {
	for {
		list := &q.fresh
		if list.head == nil {
			list = &q.old
		}
		f := list.head
		switch {
		case f == nil:
			return datagram{}, false
		case f.credit <= 0:
			f.credit += flowQuantum
			list.pop()
			q.old.push(f)
			continue
		case f.n == 0:
			list.pop()
			// A flow must not stay fresh by sending again right after its turn.
			if list == &q.fresh && q.old.head != nil {
				q.old.push(f)
			} else {
				f.active = false
			}
			continue
		}
		d := q.take(f)
		if f.aqm.drop(now, now.Sub(d.at), f.n) || q.overtaken(d.bytes()) {
			d.free()
			continue
		}
		f.credit -= d.n
		return d, true
	}
}

// overtaken reports whether the receiver would reject a message because it waited
// for too long while others went ahead.
func (q *fairQueue) overtaken(p []byte) bool {
	if len(p) < 16 {
		return false
	}
	receiver, counter := binary.LittleEndian.Uint32(p[4:]), binary.LittleEndian.Uint64(p[8:])
	if receiver != q.receiver {
		q.receiver, q.latest = receiver, counter
	}
	q.latest = max(q.latest, counter)
	return q.latest-counter > maxOvertaken
}

// clear drops everything.
func (q *fairQueue) clear() {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i := range q.flows {
		for f := &q.flows[i]; f.n > 0; {
			q.take(f).free()
		}
	}
}
