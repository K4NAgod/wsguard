package httpbind

import (
	"bytes"
	"io"
	"testing"
)

type recorder struct {
	io.ReadCloser
	writes []int
	all    bytes.Buffer
}

func (r *recorder) Write(p []byte) (int, error) {
	r.writes = append(r.writes, len(p))
	return r.all.Write(p)
}

func TestCorkedConn(t *testing.T) {
	r := &recorder{}
	c := &corkedConn{rwc: r}
	var want []byte
	write := func(n int) {
		p := bytes.Repeat([]byte{byte(len(want))}, n)
		want = append(want, p...)
		if m, err := c.Write(p); m != n || err != nil {
			t.Fatal(m, err)
		}
	}
	write(10) // not corked: at once
	c.cork()
	for range 30 {
		write(1320) // 12 fit
	}
	write(maxCorked + 1) // too large to hold: after what precedes it
	write(5)
	if err := c.uncork(); err != nil {
		t.Fatal(err)
	}
	write(7)
	if got := r.writes; len(got) != 7 || got[1] != 12*1320 || got[2] != 12*1320 || got[3] != 6*1320 {
		t.Errorf("writes: %v", got)
	}
	if !bytes.Equal(r.all.Bytes(), want) {
		t.Error("data reordered or lost")
	}
}
