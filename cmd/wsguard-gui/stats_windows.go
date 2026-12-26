package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/ipc/namedpipe"
)

// stats is what a running tunnel reports, by the public key of the peer.
type stats struct{ peers map[string]*peerStats }

type peerStats struct {
	handshake time.Time // zero if there was none
	rx, tx    uint64
}

func (service) Stats(tunnel string) (*stats, error) {
	c, err := namedpipe.DialTimeout(`\\.\pipe\ProtectedPrefix\Administrators\WireGuard\`+tunnel, time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return readStats(c)
}

// readStats asks with WireGuard's own protocol.
func readStats(c net.Conn) (*stats, error) {
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(c, "get=1\n\n"); err != nil {
		return nil, err
	}
	s := &stats{peers: map[string]*peerStats{}}
	p := &peerStats{}
	sc := bufio.NewScanner(c)
	for sc.Scan() && sc.Text() != "" {
		k, v, _ := strings.Cut(sc.Text(), "=")
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "public_key":
			p = &peerStats{}
			s.peers[v] = p
		case "last_handshake_time_sec":
			if n > 0 {
				p.handshake = time.Unix(n, 0)
			}
		case "rx_bytes":
			p.rx = uint64(n)
		case "tx_bytes":
			p.tx = uint64(n)
		case "errno":
			if n != 0 {
				return nil, fmt.Errorf("errno %d", n)
			}
		}
	}
	return s, sc.Err()
}

// base64Key turns a key from the form that the configuration parser and the tunnel
// use into the one that people see.
func base64Key(hexKey string) string {
	b, _ := hex.DecodeString(hexKey)
	return base64.StdEncoding.EncodeToString(b)
}

func formatBytes(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	f, unit := float64(n)/1024, 0
	for f >= 1024 && unit < 3 {
		f, unit = f/1024, unit+1
	}
	return fmt.Sprintf("%.2f %s", f, []string{"KiB", "MiB", "GiB", "TiB"}[unit])
}

// formatAgo has two units at most, such as "1 分 5 秒前".
func formatAgo(d time.Duration) string {
	s := int(d.Seconds())
	switch {
	case s < 1:
		return "刚刚"
	case s < 60:
		return fmt.Sprintf("%d 秒前", s)
	case s < 3600:
		return fmt.Sprintf("%d 分 %d 秒前", s/60, s%60)
	case s < 86400:
		return fmt.Sprintf("%d 小时 %d 分前", s/3600, s/60%60)
	default:
		return fmt.Sprintf("%d 天 %d 小时前", s/86400, s/3600%24)
	}
}
