package httpbind

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// h2Peer is a scripted HTTP/2 server on one connection.
type h2Peer struct {
	t      *testing.T
	fr     *http2.Framer
	frames chan any // what the client sent: "HEADERS", []byte, http2.PingFrame, ...
	req    *http2.MetaHeadersFrame
}

func (p *h2Peer) headers(end bool, kv ...string) {
	var b bytes.Buffer
	e := hpack.NewEncoder(&b)
	for i := 0; i < len(kv); i += 2 {
		e.WriteField(hpack.HeaderField{Name: kv[i], Value: kv[i+1]})
	}
	p.check(p.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: b.Bytes(), EndHeaders: true, EndStream: end}))
}

func (p *h2Peer) check(err error) {
	if err != nil {
		p.t.Error(err)
	}
}

// want returns the client's next frame, or nil if none comes.
func (p *h2Peer) want(d time.Duration) any {
	select {
	case f := <-p.frames:
		return f
	case <-time.After(d):
		return nil
	}
}

var xconnectSetting = http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1}

func dialPeer(t *testing.T, settings []http2.Setting, script func(*h2Peer)) (*h2Peer, *h2Stream, error) {
	t.Helper()
	cc, sc := net.Pipe()
	t.Cleanup(func() { cc.Close(); sc.Close() })
	p := &h2Peer{t: t, fr: http2.NewFramer(sc, sc), frames: make(chan any, 100)}
	p.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	go func() {
		io.ReadFull(sc, make([]byte, len(http2.ClientPreface)))
		for {
			f, err := p.fr.ReadFrame()
			if err != nil {
				return
			}
			switch f := f.(type) {
			case *http2.MetaHeadersFrame:
				p.req = f
				p.frames <- "HEADERS"
			case *http2.DataFrame:
				p.frames <- bytes.Clone(f.Data())
			case *http2.PingFrame:
				p.frames <- *f
			case *http2.WindowUpdateFrame:
				if f.StreamID != 0 {
					p.frames <- f.Increment
				}
			}
		}
	}()
	scripted := make(chan struct{})
	go func() {
		defer close(scripted)
		p.check(p.fr.WriteSettings(settings...))
		if script != nil && p.want(5*time.Second) == "HEADERS" {
			script(p)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, _, err := openH2Stream(ctx, cc, "a.example", "/t", http.Header{"Authorization": {"x"}, "Upgrade": {"websocket"}})
	if err == nil {
		<-scripted
	}
	return p, s, err
}

func ok(p *h2Peer) { p.headers(false, ":status", "200") }

func TestH2ClientRefused(t *testing.T) {
	x := []http2.Setting{xconnectSetting}
	for name, c := range map[string]struct {
		settings []http2.Setting
		script   func(*h2Peer)
		refused  bool
	}{
		"no RFC 8441": {nil, nil, true},
		"status 403":  {x, func(p *h2Peer) { p.headers(true, ":status", "403") }, true},
		"reset":       {x, func(p *h2Peer) { p.check(p.fr.WriteRSTStream(1, http2.ErrCodeRefusedStream)) }, true},
		"go away":     {x, func(p *h2Peer) { p.check(p.fr.WriteGoAway(0, http2.ErrCodeNo, nil)) }, false},
	} {
		_, _, err := dialPeer(t, c.settings, c.script)
		if err == nil || errors.Is(err, errNoH2WebSocket) != c.refused {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestH2ClientStream(t *testing.T) {
	small := http2.Setting{ID: http2.SettingInitialWindowSize, Val: 10}
	p, s, err := dialPeer(t, []http2.Setting{xconnectSetting, small}, func(p *h2Peer) {
		p.headers(false, ":status", "103")
		ok(p)
	})
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"method": "CONNECT", "protocol": "websocket", "scheme": "https", "authority": "a.example", "path": "/t"} {
		if got := p.req.PseudoValue(k); got != v {
			t.Errorf(":%s = %q", k, got)
		}
	}
	for _, f := range p.req.RegularFields() {
		if f.Name == "upgrade" {
			t.Error("sent an HTTP/1.1 header")
		}
	}

	read := make(chan []byte, 100)
	go func() {
		defer close(read)
		for {
			b := make([]byte, 64<<10)
			n, err := s.Read(b)
			if err != nil {
				return
			}
			read <- b[:n]
		}
	}()
	written := make(chan error, 1)
	go func() {
		_, err := s.Write(bytes.Repeat([]byte("w"), 30))
		written <- err
	}()
	data := func(n int) {
		t.Helper()
		if f, _ := p.want(time.Second).([]byte); len(f) != n {
			t.Errorf("got %d bytes, want %d", len(f), n)
		}
	}
	silent := func(why string) {
		t.Helper()
		if f := p.want(50 * time.Millisecond); f != nil {
			t.Errorf("%s: client sent %v", why, f)
		}
	}
	data(10)
	silent("window full")
	p.check(p.fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 4})) // window is now -6
	p.check(p.fr.WriteWindowUpdate(1, 6))
	silent("window 0")
	p.check(p.fr.WriteWindowUpdate(1, 5))
	data(5)
	p.check(p.fr.WriteWindowUpdate(1, 1000))
	data(15)
	if err := <-written; err != nil {
		t.Error(err)
	}

	p.check(p.fr.WritePing(false, [8]byte{7}))
	if f, _ := p.want(time.Second).(http2.PingFrame); !f.IsAck() || f.Data != [8]byte{7} {
		t.Errorf("ping answer: %v", f)
	}

	// Padding counts for flow control but is not data.
	p.check(p.fr.WriteDataPadded(1, false, []byte("hello"), make([]byte, 200)))
	if got := <-read; string(got) != "hello" {
		t.Errorf("read %q", got)
	}
	total := uint32(5 + 200 + 1)
	for total < h2ReceiveWindow/4 {
		p.check(p.fr.WriteData(1, false, make([]byte, h2FrameSize)))
		total += h2FrameSize
		<-read
	}
	if f := p.want(time.Second); f != total {
		t.Errorf("window update %v, want %d", f, total)
	}

	p.check(p.fr.WriteData(1, true, []byte("end")))
	if got := <-read; string(got) != "end" {
		t.Errorf("read %q", got)
	}
	if _, open := <-read; open {
		t.Error("no EOF after END_STREAM")
	}
}

func TestH2ClientCloseUnblocksWrite(t *testing.T) {
	zero := http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}
	_, s, err := dialPeer(t, []http2.Setting{xconnectSetting, zero}, ok)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(20*time.Millisecond, func() { s.Close() })
	if _, err := s.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Error(err)
	}
}
