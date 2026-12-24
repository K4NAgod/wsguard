// Package wgtest builds in-process WireGuard devices on gVisor netstack, so tests
// and benchmarks need neither administrator rights nor a TUN driver.
package wgtest

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Addresses inside the tunnel.
var (
	ServerIP = netip.MustParseAddr("10.77.0.1")
	ClientIP = netip.MustParseAddr("10.77.0.2")
)

// Pair is a connected server and client.
type Pair struct {
	Server, Client       *netstack.Net
	ServerDev, ClientDev *device.Device
}

// NewPair brings up two peers with fresh keys. Only the client has an endpoint.
func NewPair(serverBind, clientBind conn.Bind, endpoint string, mtu int) (*Pair, error) {
	sk, spub, err := NewKey()
	if err != nil {
		return nil, err
	}
	ck, cpub, err := NewKey()
	if err != nil {
		return nil, err
	}
	p := &Pair{}
	p.Server, p.ServerDev, err = up(ServerIP, serverBind, mtu, "server", fmt.Sprintf(
		"private_key=%s\nlisten_port=51820\npublic_key=%s\nallowed_ip=%s/32\n", sk, cpub, ClientIP))
	if err != nil {
		return nil, err
	}
	p.Client, p.ClientDev, err = up(ClientIP, clientBind, mtu, "client", fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nallowed_ip=%s/32\nendpoint=%s\npersistent_keepalive_interval=25\n",
		ck, spub, ServerIP, endpoint))
	if err != nil {
		p.ServerDev.Close()
		return nil, err
	}
	return p, nil
}

// Close shuts both devices down.
func (p *Pair) Close() {
	p.ClientDev.Close()
	p.ServerDev.Close()
}

func up(ip netip.Addr, b conn.Bind, mtu int, name, cfg string) (*netstack.Net, *device.Device, error) {
	tun, tnet, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, mtu)
	if err != nil {
		return nil, nil, err
	}
	dev := device.NewDevice(tun, b, device.NewLogger(device.LogLevelSilent, name))
	if err := dev.IpcSet(cfg); err != nil {
		dev.Close()
		return nil, nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, nil, err
	}
	return tnet, dev, nil
}

// NewKey returns a new key pair in hex.
func NewKey() (priv, pub string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(k.Bytes()), hex.EncodeToString(k.PublicKey().Bytes()), nil
}
