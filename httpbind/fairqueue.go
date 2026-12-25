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

	maxLanes   = 8
	laneGap    = 500 * time.Millisecond // a flow is like a new one after this pause
	lanePeriod = time.Second            // over which load is measured
	lightFlow  = 512 << 10              // most bytes of a light flow per lanePeriod
)

// fairQueue is a queue in which the connections inside the tunnel take turns
// (FQ-CoDel, RFC 8290), so that a download delays only itself. A connection that
// has nothing queued goes ahead of those that do: a new one, or one that sends
// little, like a game. The order within a connection never changes. Connections
// are told apart by a hash, see package flow; those that share one share a turn.
//
// The queue feeds one or more lanes, each of which is one HTTP connection. The first
// is for light flows, so that the packets TCP loses when a transfer fills the path do
// not hold up a game. A new flow starts in the least busy of the others, and moves to
// the first once it was light for a lanePeriod. The other way round, transfers would
// change to a connection that is slower at first, and be slowed down for long.
// Otherwise a flow stays in its lane while it is active, as lanes of different speed
// would change the order within it, unless another lane has much less to do.
type fairQueue struct {
	lanes [maxLanes]lane // the first is always open

	mu      sync.Mutex
	limit   int
	n       int
	flows   [flowQueues]flowQueue
	entries []entry // queued ones, and a list of free ones
	free    int32
	expired time.Time // when flows that ended were last looked for

	receiver uint32 // WireGuard session of the last datagram that left
	latest   uint64 // its highest counter so far
}

type lane struct {
	ready chan struct{} // holds a value if something may be queued

	open  bool
	fresh flowList // flows in their first round
	old   flowList
	load  int // sum of the rates of the flows that belong here
}

type entry struct {
	datagram
	next int32 // index in entries + 1, or 0
}

type flowQueue struct {
	head, tail int32 // like entry.next
	n, bytes   int
	credit     int
	lane       *lane     // where it belongs; next moves it there if it is in another
	used       time.Time // when the last datagram was queued
	since      time.Time // when the current lanePeriod began
	recent     int       // bytes in it
	rate       int       // bytes in the previous one, or a guess
	bulk       bool      // sent much in it, or kept a queue
	light      bool      // was not bulk in the previous one, nor is it now
	active     bool      // in fresh or old of a lane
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
	q := &fairQueue{limit: limit}
	for i := range q.lanes {
		q.lanes[i].ready = make(chan struct{}, 1)
	}
	q.lanes[0].open = true
	return q
}

func (l *lane) signal() {
	select {
	case l.ready <- struct{}{}:
	default:
	}
}

// openLane opens a lane besides the first, and returns nil if all are in use.
func (q *fairQueue) openLane() *lane {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i := range q.lanes {
		if l := &q.lanes[i]; !l.open {
			l.open = true
			return l
		}
	}
	return nil
}

// closeLane moves what waits for l to the other lanes.
func (q *fairQueue) closeLane(l *lane) {
	q.mu.Lock()
	defer q.mu.Unlock()
	l.open = false
	for _, list := range []*flowList{&l.fresh, &l.old} {
		for f := list.head; f != nil; f = list.head {
			list.pop()
			if f.n == 0 {
				f.active = false
				continue
			}
			q.enlist(f)
		}
	}
}

// enlist puts f, which has something queued and is in no list, in one of its lane.
func (q *fairQueue) enlist(f *flowQueue) {
	if !f.lane.open {
		f.assign(q.leastBusy())
	}
	f.lane.old.push(f)
	f.lane.signal()
}

// assign makes f belong to l, which may be nil.
func (f *flowQueue) assign(l *lane) {
	if f.lane != nil {
		f.lane.load -= f.rate
	}
	if l != nil {
		l.load += f.rate
	}
	f.lane = l
}

func (f *flowQueue) setRate(rate int) {
	f.lane.load += rate - f.rate
	f.rate = rate
}

// measure updates what is known about f before n more bytes, and assigns a lane.
func (q *fairQueue) measure(f *flowQueue, n int, now time.Time) {
	if now.Sub(q.expired) >= lanePeriod {
		q.expired = now
		for i := range q.flows {
			if f := &q.flows[i]; f.rate != 0 && now.Sub(f.used) > laneGap {
				f.setRate(0)
			}
		}
	}
	first := &q.lanes[0]
	switch {
	case now.Sub(f.used) > laneGap:
		f.assign(nil)
		f.rate = flowQuantum
		f.assign(q.leastBusy())
		f.since, f.recent, f.bulk, f.light = now, 0, false, false
	case now.Sub(f.since) >= lanePeriod:
		f.setRate(f.recent)
		f.light = !f.bulk
		f.since, f.recent, f.bulk = now, 0, false
		if f.light {
			f.assign(first)
		} else if best := q.leastBusy(); best.load < f.lane.load/2 && best.load+f.rate*3/2 < f.lane.load {
			f.assign(best)
		}
	}
	f.used = now
	f.recent += n
	if f.recent > lightFlow {
		f.setBulk()
	}
	if !f.lane.open || f.lane == first && !f.light {
		f.setRate(max(f.rate, f.recent))
		f.assign(q.leastBusy())
	}
}

// leastBusy returns the first lane only if there is no other.
func (q *fairQueue) leastBusy() *lane {
	var best *lane
	for i := range q.lanes[1:] {
		if l := &q.lanes[i+1]; l.open && (best == nil || l.load < best.load) {
			best = l
		}
	}
	if best == nil {
		best = &q.lanes[0]
	}
	return best
}

func (f *flowQueue) setBulk() { f.bulk, f.light = true, false }

// push queues d, which was copied from the message p.
func (q *fairQueue) push(d datagram, p []byte) {
	f := &q.flows[flow.Of(p)%flowQueues]
	q.mu.Lock()
	q.measure(f, d.n, d.at)
	l := f.lane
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
		l.fresh.push(f)
	}
	if q.n > q.limit {
		q.overflow()
	}
	q.mu.Unlock()
	l.signal()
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

// pop appends datagrams queued for l to batch, which has size bytes, until that is
// full.
func (q *fairQueue) pop(l *lane, batch []datagram, size int, now time.Time) []datagram {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(batch) < sendBatch && size < sendBatchBytes {
		d, ok := q.next(l, now)
		if !ok {
			return batch
		}
		batch = append(batch, d)
		size += d.n
	}
	if l.fresh.head != nil || l.old.head != nil {
		l.signal()
	}
	return batch
}

func (q *fairQueue) next(l *lane, now time.Time) (datagram, bool) {
	for {
		list := &l.fresh
		if list.head == nil {
			list = &l.old
		}
		f := list.head
		switch {
		case f == nil:
			return datagram{}, false
		case f.lane != l && f.n > 0:
			list.pop()
			q.enlist(f)
			continue
		case f.credit <= 0:
			f.credit += flowQuantum
			list.pop()
			l.old.push(f)
			continue
		case f.n == 0:
			list.pop()
			// A flow must not stay fresh by sending again right after its turn.
			if list == &l.fresh && l.old.head != nil {
				l.old.push(f)
			} else {
				f.active = false
			}
			continue
		}
		d := q.take(f)
		if f.aqm.drop(now, now.Sub(d.at), f.n) {
			f.setBulk() // or a slow lane would keep it: there it cannot send much
			d.free()
			continue
		}
		if q.overtaken(d.bytes()) {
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
		f := &q.flows[i]
		for f.n > 0 {
			q.take(f).free()
		}
		f.active = false
	}
	for i := range q.lanes {
		q.lanes[i].fresh, q.lanes[i].old = flowList{}, flowList{}
	}
}
