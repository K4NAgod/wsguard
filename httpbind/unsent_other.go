//go:build !linux

package httpbind

import "net"

// limitUnsent does nothing. macOS has the option too, but there it only changes
// when a socket counts as writable, which Go asks only after a write failed.
func limitUnsent(net.Conn) {}
