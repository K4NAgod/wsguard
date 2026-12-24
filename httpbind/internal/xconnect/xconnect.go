// Package xconnect turns on extended CONNECT (RFC 8441) in Go's HTTP/2 servers.
//
// They support it only when GODEBUG contains http2xconnect=1 while their package
// is initialized, because most WebSocket packages cannot handle it. Ours can.
// Go initializes packages that are ready in the order of their import paths, and
// this one, which needs only os, sorts before golang.org/x/net/http2 and
// net/http/internal/http2. TestTunnel fails if that ever stops working.
package xconnect

import "os"

var old, had = os.LookupEnv("GODEBUG")

func init() { os.Setenv("GODEBUG", old+",http2xconnect=1") }

// Restore resets GODEBUG, so that child processes do not inherit the setting.
// Call it from a package that imports the HTTP/2 one.
func Restore() {
	if had {
		os.Setenv("GODEBUG", old)
	} else {
		os.Unsetenv("GODEBUG")
	}
}
