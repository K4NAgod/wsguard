package httpbind

import (
	"encoding/binary"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/internal/flow"
	"golang.zx2c4.com/wireguard/tun"
)

// udpPacket is a TUN device that yields a packet from one source port.
type udpPacket struct {
	tun.Device
	port uint16
}

func (u udpPacket) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	p := bufs[0][offset:]
	clear(p[:28])
	p[0], p[9] = 0x45, 17
	binary.BigEndian.PutUint16(p[20:], u.port)
	sizes[0] = 28
	return 1, nil
}

// queueTest pushes messages with increasing counters.
type queueTest struct {
	*fairQueue
	counter uint64
}

func (q *queueTest) add(port uint16, size int, at time.Time) (counter uint64) {
	buf := make([]byte, 2048)
	flow.Mark(udpPacket{port: port}).Read([][]byte{buf}, make([]int, 1), 16)
	p := buf[:size]
	clear(p[:16])
	p[0] = 4
	binary.LittleEndian.PutUint64(p[8:], q.counter)
	q.counter++
	d := copyDatagram(p)
	d.at = at
	q.push(d, p)
	return q.counter - 1
}

func (q *queueTest) all(now time.Time) (counters []uint64) {
	for q.n > 0 {
		for _, d := range q.pop(&q.lanes[0], nil, 0, now) {
			counters = append(counters, binary.LittleEndian.Uint64(d.bytes()[8:]))
			d.free()
		}
	}
	return counters
}

const fullSize = MTU + 32

func TestFairQueueTurns(t *testing.T) {
	now := time.Now()
	q := &queueTest{fairQueue: newFairQueue(defaultQueueLen)}
	owner := map[uint64]int{}
	for range 100 {
		owner[q.add(1, fullSize, now)] = 1
	}
	for range 50 {
		owner[q.add(2, fullSize, now)] = 2
	}
	// The first connection has had its turn when a third one starts.
	first := q.pop(&q.lanes[0], nil, sendBatchBytes-1, now)
	if len(first) != 1 {
		t.Fatalf("got %d messages", len(first))
	}
	owner[q.add(3, 100, now)] = 3

	got := q.all(now)
	if len(got) != 150 {
		t.Fatalf("got %d messages, want 150", len(got))
	}
	count, last := map[int]int{}, map[int]uint64{}
	for i, c := range got {
		o := owner[c]
		count[o]++
		if count[o] > 1 && c <= last[o] {
			t.Fatalf("connection %d: message %d after %d", o, c, last[o])
		}
		last[o] = c
		if i == 5 && count[3] != 1 {
			t.Errorf("the new connection is still waiting: %v", count)
		}
		if i < 90 && max(count[1]-count[2], count[2]-count[1]) > 2 {
			t.Fatalf("unequal shares after %d messages: %v", i+1, count)
		}
	}
}

func TestFairQueueOverflow(t *testing.T) {
	const limit = 1000
	now := time.Now()
	q := &queueTest{fairQueue: newFairQueue(limit)}
	small := q.add(1, 100, now)
	for range 5 * limit {
		q.add(2, fullSize, now)
		if q.n > limit {
			t.Fatalf("%d messages queued", q.n)
		}
	}
	if len(q.entries) > limit+1 {
		t.Errorf("%d entries allocated", len(q.entries))
	}
	got := q.all(now)
	if got[0] != small {
		t.Errorf("message of the small connection was dropped or delayed")
	}
	if last := got[len(got)-1]; last != q.counter-1 {
		t.Errorf("last message is %d, want the newest, %d", last, q.counter-1)
	}
}

// What waited until the receiver would take it for a replay is not worth sending.
func TestFairQueueOvertaken(t *testing.T) {
	now := time.Now()
	q := &queueTest{fairQueue: newFairQueue(defaultQueueLen)}
	q.add(1, 100, now)
	q.counter = maxOvertaken + 5
	q.add(2, 100, now)
	q.pop(&q.lanes[0], nil, 0, now)
	q.counter = 3
	q.add(1, 100, now) // too old by 2
	q.counter = 6
	ok := q.add(1, 100, now)
	if got := q.all(now); len(got) != 1 || got[0] != ok {
		t.Errorf("got %v, want only %d", got, ok)
	}
}

func TestFairQueueClear(t *testing.T) {
	now := time.Now()
	q := &queueTest{fairQueue: newFairQueue(defaultQueueLen)}
	for port := range uint16(300) {
		q.add(port, 100, now)
	}
	q.clear()
	if got := q.pop(&q.lanes[0], nil, 0, now); q.n != 0 || len(got) != 0 {
		t.Fatalf("%d messages left", len(got))
	}
	want := q.add(5, 100, now)
	if got := q.all(now); len(got) != 1 || got[0] != want {
		t.Errorf("after clear: got %v, want %d", got, want)
	}

	// A connection to the server was lost, and now there are two.
	q.add(5, 100, now)
	<-q.lanes[0].ready
	q.clear()
	second := q.openLane()
	want = q.add(5, 100, now)
	if len(second.ready) == 0 {
		t.Fatal("nothing wakes the second lane")
	}
	got := q.pop(second, nil, 0, now)
	if len(got) != 1 || binary.LittleEndian.Uint64(got[0].bytes()[8:]) != want {
		t.Errorf("the second lane has %d messages, want 1", len(got))
	}
}

// The first lane is only for a connection that has been light for a while. The others
// stay in one lane each.
func TestFairQueueLanes(t *testing.T) {
	now := time.Now()
	q := &queueTest{fairQueue: newFairQueue(defaultQueueLen)}
	lanes := []*lane{&q.lanes[0], q.openLane(), q.openLane()}
	const light = 0 // the others are bulk
	owner := map[uint64]uint16{}
	for range 4 { // for almost a second
		q.add(light, 100, now)
		if got := q.pop(lanes[1], q.pop(lanes[2], nil, 0, now), 0, now); len(got) != 1 {
			t.Fatalf("got %d messages, want 1", len(got))
		}
		now = now.Add(laneGap / 2)
	}
	for range 300 {
		owner[q.add(light, 100, now)] = light
		for port := range uint16(6) {
			owner[q.add(port+1, fullSize, now)] = port + 1
		}
	}
	where, last := map[uint16]*lane{}, map[uint16]uint64{}
	take := func(l *lane) {
		for _, d := range q.pop(l, nil, 0, now) {
			c := binary.LittleEndian.Uint64(d.bytes()[8:])
			d.free()
			o := owner[c]
			delete(owner, c)
			if was, ok := where[o]; ok && was != l {
				t.Fatalf("connection %d changed lanes", o)
			} else if ok && c <= last[o] {
				t.Fatalf("connection %d: message %d after %d", o, c, last[o])
			}
			where[o], last[o] = l, c
		}
	}
	for range 3 {
		for _, l := range lanes {
			take(l)
		}
	}
	perLane := map[*lane]int{}
	for _, l := range where {
		perLane[l]++
	}
	if where[light] != lanes[0] || perLane[lanes[0]] != 1 || perLane[lanes[1]] != 3 || perLane[lanes[2]] != 3 {
		t.Errorf("lane of the light connection: %d, connections per lane: %d %d %d", slices.Index(lanes, where[light]),
			perLane[lanes[0]], perLane[lanes[1]], perLane[lanes[2]])
	}

	// What waits in a lane that closes goes out through the others, in order.
	q.closeLane(lanes[1])
	maps.DeleteFunc(where, func(_ uint16, l *lane) bool { return l == lanes[1] })
	if got := q.pop(lanes[1], nil, 0, now); len(got) != 0 {
		t.Errorf("%d messages left in the closed lane", len(got))
	}
	for len(lanes[0].ready)+len(lanes[2].ready) > 0 {
		for _, l := range []*lane{lanes[0], lanes[2]} {
			for len(l.ready) > 0 {
				<-l.ready
				take(l)
			}
		}
	}
	if len(owner) != 0 || q.n != 0 {
		t.Errorf("%d messages were lost, %d are left", len(owner), q.n)
	}

	// The lane can be used again.
	if l := q.openLane(); l != lanes[1] {
		t.Fatal("the closed lane is not free")
	}
	more := 0
	for q.openLane() != nil {
		more++
	}
	if more != maxLanes-len(lanes) {
		t.Errorf("%d more lanes, want %d", more, maxLanes-len(lanes))
	}
}

// Lanes that open during transfers get a share of them.
func TestFairQueueBalance(t *testing.T) {
	now := time.Now()
	q := &queueTest{fairQueue: newFairQueue(defaultQueueLen)}
	lanes := []*lane{&q.lanes[0], q.openLane()}
	const flows = 6
	last := map[uint16]uint64{}
	owner := map[uint64]uint16{}
	perLane := make([]map[uint16]bool, 4)
	for step := range 400 { // 4 seconds
		if step == 50 || step == 60 {
			lanes = append(lanes, q.openLane())
		}
		for port := range uint16(flows) {
			for range 10 {
				owner[q.add(port, fullSize, now)] = port
			}
		}
		now = now.Add(10 * time.Millisecond)
		for i, l := range lanes {
			if step%100 == 0 {
				perLane[i] = map[uint16]bool{}
			}
			for len(l.ready) > 0 {
				<-l.ready
				for _, d := range q.pop(l, nil, 0, now) {
					c := binary.LittleEndian.Uint64(d.bytes()[8:])
					d.free()
					o := owner[c]
					if c < last[o] {
						t.Fatalf("connection %d: message %d after %d", o, c, last[o])
					}
					last[o] = c
					perLane[i][o] = true
				}
			}
		}
	}
	if q.n > flows*10 {
		t.Errorf("%d messages are stuck", q.n)
	}
	for i, want := range []int{0, 2, 2, 2} {
		if got := len(perLane[i]); got != want {
			t.Errorf("lane %d has %d connections, want %d", i, got, want)
		}
	}
}
