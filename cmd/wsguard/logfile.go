package main

import "os"

// logFile is a log that keeps its size bounded: a full file is renamed to
// name.1, replacing the previous one.
type logFile struct {
	name string
	max  int64
	f    *os.File
	size int64
}

func openLog(name string, max int64) (*logFile, error) {
	l := &logFile{name: name, max: max}
	return l, l.open()
}

func (l *logFile) open() (err error) {
	if l.f, err = os.OpenFile(l.name, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600); err != nil {
		return err
	}
	fi, err := l.f.Stat()
	if err == nil {
		l.size = fi.Size()
	}
	return err
}

// Write is called by package log, one call at a time.
func (l *logFile) Write(p []byte) (int, error) {
	if l.size > 0 && l.size+int64(len(p)) > l.max {
		l.f.Close()
		os.Rename(l.name, l.name+".1") // if this fails, the file just grows on
		if err := l.open(); err != nil {
			return 0, err
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return n, err
}
