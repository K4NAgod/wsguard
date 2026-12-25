package httpbind

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// h2Stream is the client side of one extended CONNECT stream on an HTTP/2
// connection of its own. As of Go 1.27, net/http and x/net/http2 clients reject
// the :protocol pseudo-header that RFC 8441 needs.
//
// Read must be called continuously, because it also handles all other frames.
// It buffers nothing: a slow reader holds up the TCP connection.
type h2Stream struct {
	nc    net.Conn
	fr    *http2.Framer
	hbuf  bytes.Buffer
	henc  *hpack.Encoder
	close func() error

	// Used by Read only.
	data     []byte // unread part of the last DATA frame
	eof      bool   // after data
	consumed uint32 // received bytes not yet returned to the peer's windows

	wmu sync.Mutex // held while writing a frame

	mu         sync.Mutex
	cond       sync.Cond // the windows grew or err was set
	err        error
	connWindow int64 // what the peer lets us send
	window     int64
	initial    int64 // the peer's INITIAL_WINDOW_SIZE
	maxFrame   int
	extended   bool // the peer supports extended CONNECT
}

const (
	h2StreamID      = 1
	h2ReceiveWindow = 16 << 20 // allows 500 Mbit/s at 200 ms round trip
	h2DefaultWindow = 65535
	h2FrameSize     = 16 << 10
	h2MaxHeaderList = 1 << 20
)

// openH2Stream sends a CONNECT request for a WebSocket and returns the stream and
// the response header. The error is errNoH2WebSocket if the server works but
// refused. Until it returns, ctx being done closes nc.
func openH2Stream(ctx context.Context, nc net.Conn, authority, path string, header http.Header) (_ *h2Stream, _ http.Header, err error) {
	s := &h2Stream{
		nc: nc, fr: http2.NewFramer(nc, bufio.NewReader(nc)), close: sync.OnceValue(nc.Close),
		connWindow: h2DefaultWindow, window: h2DefaultWindow, initial: h2DefaultWindow, maxFrame: h2FrameSize,
	}
	s.cond.L = &s.mu
	s.henc = hpack.NewEncoder(&s.hbuf)
	s.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	s.fr.MaxHeaderListSize = h2MaxHeaderList
	s.fr.SetMaxReadFrameSize(h2FrameSize)

	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer func() {
		if !stop() && ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			s.Close()
		}
	}()

	if _, err := io.WriteString(nc, http2.ClientPreface); err != nil {
		return nil, nil, err
	}
	err = errors.Join(
		s.fr.WriteSettings(
			http2.Setting{ID: http2.SettingEnablePush, Val: 0},
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: h2ReceiveWindow},
			http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: h2MaxHeaderList}),
		s.fr.WriteWindowUpdate(0, h2ReceiveWindow-h2DefaultWindow))
	if err != nil {
		return nil, nil, err
	}

	// The server's first frame tells whether it supports this.
	f, err := s.fr.ReadFrame()
	if err != nil {
		return nil, nil, err
	}
	if sf, ok := f.(*http2.SettingsFrame); !ok || sf.IsAck() {
		return nil, nil, fmt.Errorf("http2: first frame is %v, not SETTINGS", f.Header().Type)
	}
	if _, err := s.handle(f); err != nil {
		return nil, nil, err
	}
	if !s.extended {
		return nil, nil, fmt.Errorf("%w: server does not support RFC 8441", errNoH2WebSocket)
	}

	if err := s.writeRequest(authority, path, header); err != nil {
		return nil, nil, err
	}
	for {
		h, err := s.next()
		if se := (http2.StreamError{}); errors.As(err, &se) {
			return nil, nil, fmt.Errorf("%w: %w", errNoH2WebSocket, err)
		}
		if err != nil {
			return nil, nil, err
		}
		if h == nil {
			return nil, nil, errors.New("http2: DATA before the response header")
		}
		status := h.PseudoValue("status")
		if strings.HasPrefix(status, "1") && !h.StreamEnded() {
			continue // informational
		}
		if status != "200" || h.StreamEnded() {
			return nil, nil, fmt.Errorf("%w: status %s", errNoH2WebSocket, status)
		}
		resp := http.Header{}
		for _, f := range h.RegularFields() {
			resp.Add(f.Name, f.Value)
		}
		return s, resp, nil
	}
}

func (s *h2Stream) writeRequest(authority, path string, header http.Header) error {
	field := func(name, value string) { s.henc.WriteField(hpack.HeaderField{Name: name, Value: value}) }
	field(":method", http.MethodConnect)
	field(":protocol", "websocket")
	field(":scheme", "https")
	field(":authority", authority)
	field(":path", path)
	for k, vs := range header {
		switch k = strings.ToLower(k); k {
		case "connection", "upgrade", "host", "sec-websocket-key": // HTTP/1.1 only
			continue
		}
		for _, v := range vs {
			field(k, v)
		}
	}
	if header.Get("User-Agent") == "" {
		field("user-agent", "Go-http-client/2.0")
	}
	if s.hbuf.Len() > h2FrameSize {
		return errors.New("http2: request header too large")
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: h2StreamID, BlockFragment: s.hbuf.Bytes(), EndHeaders: true})
}

// next handles frames until the stream receives a header, which it returns, or
// data, which it leaves in s.data and s.eof.
func (s *h2Stream) next() (*http2.MetaHeadersFrame, error) {
	for {
		f, err := s.fr.ReadFrame()
		if err != nil {
			return nil, s.fail(err)
		}
		done, err := s.handle(f)
		if err != nil {
			return nil, s.fail(err)
		}
		if done {
			h, _ := f.(*http2.MetaHeadersFrame)
			return h, nil
		}
	}
}

// handle processes a frame and reports whether it is a header or data of the stream.
func (s *h2Stream) handle(f http2.Frame) (bool, error) {
	switch f := f.(type) {
	case *http2.DataFrame:
		if f.StreamID != h2StreamID {
			return false, http2.ConnectionError(http2.ErrCodeProtocol)
		}
		s.data, s.eof = f.Data(), f.StreamEnded()
		s.consumed += f.Length // padding counts too
		if s.consumed >= h2ReceiveWindow/4 {
			n := s.consumed
			s.consumed = 0
			s.wmu.Lock()
			defer s.wmu.Unlock()
			return true, errors.Join(s.fr.WriteWindowUpdate(0, n), s.fr.WriteWindowUpdate(h2StreamID, n))
		}
		return true, nil
	case *http2.MetaHeadersFrame:
		if f.StreamID != h2StreamID || f.Truncated {
			return false, http2.ConnectionError(http2.ErrCodeProtocol)
		}
		return true, nil
	case *http2.SettingsFrame:
		if f.IsAck() {
			return false, nil
		}
		if err := f.ForeachSetting(s.set); err != nil {
			return false, err
		}
		s.wmu.Lock()
		defer s.wmu.Unlock()
		return false, s.fr.WriteSettingsAck()
	case *http2.WindowUpdateFrame:
		s.mu.Lock()
		defer s.mu.Unlock()
		w := &s.connWindow
		if f.StreamID != 0 {
			w = &s.window
		}
		if *w += int64(f.Increment); *w > 1<<31-1 {
			return false, http2.ConnectionError(http2.ErrCodeFlowControl)
		}
		s.cond.Broadcast()
	case *http2.PingFrame:
		if !f.IsAck() {
			s.wmu.Lock()
			defer s.wmu.Unlock()
			return false, s.fr.WritePing(true, f.Data)
		}
	case *http2.RSTStreamFrame:
		return false, http2.StreamError{StreamID: f.StreamID, Code: f.ErrCode}
	case *http2.GoAwayFrame:
		if f.LastStreamID < h2StreamID { // otherwise the stream may continue
			return false, http2.GoAwayError{LastStreamID: f.LastStreamID, ErrCode: f.ErrCode, DebugData: string(f.DebugData())}
		}
	case *http2.PushPromiseFrame:
		return false, http2.ConnectionError(http2.ErrCodeProtocol) // disabled in our SETTINGS
	}
	return false, nil
}

func (s *h2Stream) set(v http2.Setting) error {
	if err := v.Valid(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch v.ID {
	case http2.SettingInitialWindowSize: // also changes the window in use, maybe below 0
		s.window += int64(v.Val) - s.initial
		s.initial = int64(v.Val)
		s.cond.Broadcast()
	case http2.SettingMaxFrameSize:
		s.maxFrame = int(v.Val)
	case http2.SettingHeaderTableSize:
		s.henc.SetMaxDynamicTableSizeLimit(v.Val)
	case http2.SettingEnableConnectProtocol:
		s.extended = v.Val == 1
	}
	return nil
}

func (s *h2Stream) Read(p []byte) (int, error) {
	for len(s.data) == 0 {
		if s.eof {
			return 0, io.EOF
		}
		h, err := s.next()
		if err != nil {
			return 0, err
		}
		s.eof = s.eof || h != nil // trailers
	}
	n := copy(p, s.data)
	s.data = s.data[n:]
	return n, nil
}

func (s *h2Stream) Write(p []byte) (n int, err error) {
	for n < len(p) {
		k, err := s.reserve(len(p) - n)
		if err != nil {
			return n, err
		}
		s.wmu.Lock()
		err = s.fr.WriteData(h2StreamID, false, p[n:n+k])
		s.wmu.Unlock()
		if err != nil {
			return n, s.fail(err)
		}
		n += k
	}
	return n, nil
}

// reserve waits until at least one byte may be sent and takes up to n from the windows.
func (s *h2Stream) reserve(n int) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.err == nil && min(s.connWindow, s.window) <= 0 {
		s.cond.Wait()
	}
	if s.err != nil {
		return 0, s.err
	}
	n = min(n, s.maxFrame, int(min(s.connWindow, s.window)))
	s.connWindow -= int64(n)
	s.window -= int64(n)
	return n, nil
}

// fail ends the stream and returns the error that ended it first.
func (s *h2Stream) fail(err error) error {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	err = s.err
	s.cond.Broadcast()
	s.mu.Unlock()
	s.close()
	return err
}

// Close unblocks Read and Write.
func (s *h2Stream) Close() error {
	s.fail(net.ErrClosed)
	return nil
}
