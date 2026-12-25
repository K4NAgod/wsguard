package httpbind

import (
	"encoding/binary"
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
		for _, d := range q.pop(nil, 0, now) {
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
	first := q.pop(nil, sendBatchBytes-1, now)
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
	q.pop(nil, 0, now)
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
	if got := q.pop(nil, 0, now); q.n != 0 || len(got) != 0 {
		t.Fatalf("%d messages left", len(got))
	}
	want := q.add(5, 100, now)
	if got := q.all(now); len(got) != 1 || got[0] != want {
		t.Errorf("after clear: got %v, want %d", got, want)
	}
}
