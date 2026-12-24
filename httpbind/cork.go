package httpbind

import (
	"io"
	"net"
	"sync"
)

// maxCorked fills one TLS record: HTTP/2 puts a 9-byte frame header before it.
const maxCorked = 16<<10 - 9

// corkedConn can hold back writes and pass them on as one. The websocket package
// writes every message by itself, and the system call that costs, not encryption,
// is what limits throughput.
type corkedConn struct {
	net.Conn // nil; the websocket package uses only the methods below
	rwc      io.ReadWriteCloser

	mu     sync.Mutex
	corked bool
	buf    []byte
}

func (c *corkedConn) Read(p []byte) (int, error) { return c.rwc.Read(p) }

// Close does not take mu, so that it can interrupt a blocked Write.
func (c *corkedConn) Close() error { return c.rwc.Close() }

func (c *corkedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.buf)+len(p) > maxCorked {
		if err := c.flush(); err != nil {
			return 0, err
		}
	}
	if !c.corked || len(p) > maxCorked {
		return c.rwc.Write(p)
	}
	c.buf = append(c.buf, p...)
	return len(p), nil
}

func (c *corkedConn) cork() {
	c.mu.Lock()
	c.corked = true
	c.mu.Unlock()
}

func (c *corkedConn) uncork() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.corked = false
	return c.flush()
}

func (c *corkedConn) flush() error {
	if len(c.buf) == 0 {
		return nil
	}
	_, err := c.rwc.Write(c.buf)
	c.buf = c.buf[:0]
	return err
}
