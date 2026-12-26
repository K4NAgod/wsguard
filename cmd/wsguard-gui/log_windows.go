package main

import (
	"io"
	"os"
	"strings"
)

// logTail follows the log of the service. It opens the file only while it reads:
// the service could not start a new one otherwise.
type logTail struct {
	name string
	pos  int64
}

// next returns what is new, at most the last 256 KiB. With reset it belongs to a
// new file, and does not follow what came before.
func (l *logTail) next() (text string, reset bool) {
	f, err := os.Open(l.name)
	if err != nil {
		return "", false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", false
	}
	if fi.Size() < l.pos {
		l.pos, reset = 0, true
	}
	skip := fi.Size()-l.pos > 256<<10
	if skip {
		l.pos = fi.Size() - 256<<10
	}
	b, _ := io.ReadAll(io.NewSectionReader(f, l.pos, fi.Size()-l.pos))
	text = string(b)
	if skip {
		_, text, _ = strings.Cut(text, "\n") // the first line is not complete
	}
	// Leave a line that is still being written for the next time.
	end := strings.LastIndex(text, "\n") + 1
	l.pos += int64(len(b) - len(text) + end)
	return strings.ReplaceAll(text[:end], "\n", "\r\n"), reset || skip
}

// tail returns the last lines that were added to a log since it had a size.
func tail(name string, size int64) string {
	text, _ := (&logTail{name: name, pos: size}).next()
	lines := strings.Split(strings.TrimSpace(text), "\r\n")
	return strings.Join(lines[max(0, len(lines)-10):], "\n")
}
