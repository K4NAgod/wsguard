package httpbind

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/quic-go/quic-go"
)

// fakeStream carries datagrams of up to limit bytes.
type fakeStream struct {
	io.Reader
	limit int
	sent  [][]byte
}

func (s *fakeStream) SendDatagram(p []byte) error {
	if len(p) > s.limit {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(s.limit)}
	}
	s.sent = append(s.sent, bytes.Clone(p))
	return nil
}

func (s *fakeStream) ReceiveDatagram(context.Context) ([]byte, error) {
	if len(s.sent) == 0 {
		return nil, io.EOF
	}
	p := s.sent[0]
	s.sent = s.sent[1:]
	return p, nil
}

func TestParts(t *testing.T) {
	r, w := io.Pipe() // the end of the stream would end the session
	defer w.Close()
	str := &fakeStream{Reader: r, limit: 1000}
	l := newWTLink(str, func() {})
	defer l.close()
	send := func(sizes ...int) {
		t.Helper()
		for _, n := range sizes {
			d := copyDatagram(message(n, byte(n)))
			if err := l.send(t.Context(), []datagram{d}); err != nil {
				t.Fatal(err)
			}
		}
	}
	expect := func(sizes ...int) {
		t.Helper()
		for _, n := range sizes {
			d, err := l.recv(t.Context())
			if err != nil {
				t.Fatalf("want %d bytes: %v", n, err)
			}
			if !bytes.Equal(d.bytes(), message(n, byte(n))) {
				t.Errorf("got %d bytes, want %d", d.n, n)
			}
		}
		if d, err := l.recv(t.Context()); err != io.EOF {
			t.Errorf("got another %d bytes, %v", d.n, err)
		}
	}

	send(1000, 1001, 100, 1900)
	if len(str.sent) != 6 {
		t.Errorf("sent %d datagrams, want 6", len(str.sent))
	}
	expect(1000, 1001, 100, 1900)

	send(5000) // too large even for two
	expect()

	// The parts change places, and one comes twice.
	send(1500)
	str.sent = [][]byte{str.sent[1], str.sent[1], str.sent[0]}
	expect(1500)

	// A lost part does not harm later messages, even in the same slot.
	send(1200)
	str.sent = str.sent[:1]
	for range maxPending {
		send(1300)
	}
	want := make([]int, maxPending)
	for i := range want {
		want[i] = 1300
	}
	expect(want...)
}
