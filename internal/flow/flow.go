// Package flow tells which connection inside the tunnel a WireGuard message belongs
// to, although it is encrypted.
//
// It relies on wireguard-go encrypting each packet in the buffer into which it was
// read from the TUN device, and on that buffer being larger than any message. Mark
// leaves a mark in the unused end of the buffer, and Of finds it there. Marks never
// leave the process. If wireguard-go changes this, all messages look like one
// connection, and TestThroughWireGuard fails.
package flow

import (
	"encoding/binary"
	"hash/maphash"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	magic    = 0x9d3f61c5
	markSize = 8 // magic and hash
)

var seed = maphash.MakeSeed()

// Mark returns dev with every packet read from it marked.
func Mark(dev tun.Device) tun.Device { return marker{dev} }

type marker struct{ tun.Device }

func (m marker) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := m.Device.Read(bufs, sizes, offset)
	for i := range n {
		end := offset + sizes[i]
		if b := bufs[i][:cap(bufs[i])]; len(b)-end >= markSize {
			b = b[len(b)-markSize:]
			binary.NativeEndian.PutUint32(b, magic)
			binary.NativeEndian.PutUint32(b[4:], hash(bufs[i][offset:end]))
		}
	}
	return n, err
}

// Of returns a hash of the connection that an encrypted message belongs to, or 0 if
// it is unknown.
func Of(msg []byte) uint32 {
	b := msg[:cap(msg)]
	if len(b)-len(msg) < markSize {
		return 0
	}
	b = b[len(b)-markSize:]
	if binary.NativeEndian.Uint32(b) != magic {
		return 0
	}
	return binary.NativeEndian.Uint32(b[4:])
}

// hash covers the addresses, the protocol, and the ports if there are any. All
// fragments of a packet must get the same hash, and only the first has ports.
func hash(p []byte) uint32 {
	const tcp, udp = 6, 17
	var key [37]byte
	var rest []byte
	n := 1
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		key[0] = p[9]
		n += copy(key[n:], p[12:20])
		if head := int(p[0]&15) * 4; binary.BigEndian.Uint16(p[6:])&0x3fff == 0 && len(p) >= head {
			rest = p[head:]
		}
	case len(p) >= 40 && p[0]>>4 == 6:
		key[0] = p[6]
		n += copy(key[n:], p[8:40])
		rest = p[40:]
	default:
		return 0
	}
	if (key[0] == tcp || key[0] == udp) && len(rest) >= 4 {
		n += copy(key[n:], rest[:4])
	}
	return uint32(maphash.Bytes(seed, key[:n]))
}
