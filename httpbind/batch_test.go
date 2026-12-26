package httpbind

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.zx2c4.com/wireguard/conn"
)

// message returns a WireGuard data message of n bytes.
func message(n int, fill byte) []byte {
	p := bytes.Repeat([]byte{fill}, n)
	copy(p, []byte{4, 0, 0, 0})
	return p
}

type fakeLink struct {
	link
	batches [][]int // sizes
}

func (l *fakeLink) send(_ context.Context, batch []datagram) error {
	var sizes []int
	for _, d := range batch {
		sizes = append(sizes, d.n)
	}
	l.batches = append(l.batches, sizes)
	return nil
}

func TestSendOrder(t *testing.T) {
	b := New(Options{})
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	lane := &lane{endpoint: &endpoint{}, sendQueues: b.newQueues()}
	lane.attach(lane)
	send := func(msgs ...[]byte) {
		if err := b.Send(msgs, lane.endpoint); err != nil {
			t.Fatal(err)
		}
	}
	const full = MTU + 32
	l := &fakeLink{}
	for range 30 {
		send(message(full, 0))
	}
	handshake := message(148, 0)
	handshake[0] = 1
	send(message(96, 0), handshake, message(32, 0))
	for len(lane.data.ready) > 0 {
		<-lane.data.ready
		if err := lane.sendQueued(t.Context(), l); err != nil {
			t.Fatal(err)
		}
	}
	// Control messages go first; other small ones keep their place.
	if got := l.batches[0]; !slices.Equal(got[:3], []int{148, 32, full}) {
		t.Errorf("first batch: %v", got)
	}
	if last := l.batches[len(l.batches)-1]; len(l.batches) != 3 || last[len(last)-1] != 96 {
		t.Errorf("batches: %v", l.batches)
	}
	for i, got := range l.batches {
		wire := 0
		for _, n := range got {
			wire += n + 2
		}
		if wire+8 > maxCorked {
			t.Errorf("batch %d has %d bytes, more than a TLS record", i, wire)
		}
	}
}

// open returns a server Bind behind HTTP, its URL and a function that receives.
func open(t *testing.T) (*Bind, string, func() ([]byte, conn.Endpoint)) {
	t.Helper()
	b := New(Options{})
	recv, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	return b, "ws" + strings.TrimPrefix(srv.URL, "http"), func() ([]byte, conn.Endpoint) {
		p, sizes, eps := [][]byte{make([]byte, maxDatagram)}, make([]int, 1), make([]conn.Endpoint, 1)
		if _, err := recv[0](p, sizes, eps); err != nil {
			t.Error(err)
		}
		return p[0][:sizes[0]], eps[0]
	}
}

// A client from before batches sends and gets one datagram per message.
func TestClientWithoutBatches(t *testing.T) {
	b, url, recv := open(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	want := [][]byte{message(1312, 1), message(96, 2), message(1312, 3)}
	var ep conn.Endpoint
	for _, p := range want {
		if err := ws.Write(ctx, websocket.MessageBinary, p); err != nil {
			t.Fatal(err)
		}
		var got []byte
		if got, ep = recv(); !bytes.Equal(got, p) {
			t.Fatalf("server got %d bytes, want %d", len(got), len(p))
		}
	}
	if err := b.Send(want, ep); err != nil {
		t.Fatal(err)
	}
	for range want {
		_, got, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(want, func(p []byte) bool { return bytes.Equal(p, got) }) {
			t.Errorf("client got %d unexpected bytes", len(got))
		}
	}
}

// A server from before batches gets one datagram per message, and no older server
// gets more than one connection.
func TestOldServers(t *testing.T) {
	t.Run("without batches", func(t *testing.T) { testOldServer(t) })
	t.Run("without lanes", func(t *testing.T) { testOldServer(t, batchProtocol) })
}

func testOldServer(t *testing.T, protocols ...string) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: protocols})
		if err != nil {
			return
		}
		defer ws.CloseNow()
		for {
			_, p, err := ws.Read(r.Context())
			if err != nil || ws.Write(r.Context(), websocket.MessageBinary, p) != nil {
				return
			}
		}
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b := New(Options{TLSConfig: &tls.Config{InsecureSkipVerify: true}})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := b.dialH1(ctx, &lane{endpoint: &endpoint{url: u}, id: "a.1"}); !errors.Is(err, errNoLanes) {
		t.Errorf("second lane: %v", err)
	}
	l, err := b.dialH1(ctx, &lane{endpoint: &endpoint{url: u}, id: "a.0", first: true})
	if err != nil {
		t.Fatal(err)
	}
	defer l.close()
	want := [][]byte{message(1312, 1), message(96, 2)}
	if err := l.send(ctx, []datagram{copyDatagram(want[0]), copyDatagram(want[1])}); err != nil {
		t.Fatal(err)
	}
	for _, p := range want {
		d, err := l.recv(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(d.bytes(), p) {
			t.Errorf("got %d bytes, want %d", d.n, len(p))
		}
	}
}

func TestBatchedMessages(t *testing.T) {
	_, url, recv := open(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dial := func() *websocket.Conn {
		ws, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{Subprotocols: []string{batchProtocol}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ws.CloseNow() })
		if ws.Subprotocol() != batchProtocol {
			t.Fatal("server does not batch")
		}
		return ws
	}
	ws := dial()
	big := message(maxDatagram, 5)
	for _, m := range [][]byte{
		{}, // nothing
		append([]byte{0, 0, 0, 2, 'a', 'b', 0, 1, 'c'}, append([]byte{0xff, 0xff}, big...)...),
	} {
		if err := ws.Write(ctx, websocket.MessageBinary, m); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range [][]byte{{}, []byte("ab"), []byte("c"), big} {
		if got, _ := recv(); !bytes.Equal(got, want) {
			t.Errorf("got %d bytes, want %d", len(got), len(want))
		}
	}
	// A length beyond the message ends the connection, not the server.
	for _, bad := range [][]byte{{0, 3, 'a'}, {0}} {
		ws := dial()
		if err := ws.Write(ctx, websocket.MessageBinary, bad); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ws.Read(ctx); err == nil || ctx.Err() != nil {
			t.Errorf("%v: connection still open", bad)
		}
	}
	ws = dial()
	ws.Write(ctx, websocket.MessageBinary, []byte{0, 1, 'z'})
	if got, _ := recv(); string(got) != "z" {
		t.Errorf("got %q", got)
	}
}
