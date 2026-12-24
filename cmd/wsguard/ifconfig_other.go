//go:build !windows && !linux

package main

import (
	"errors"
	"net/netip"

	"github.com/K4NAgod/wsguard/internal/config"
	"golang.zx2c4.com/wireguard/tun"
)

func withNAT(dev tun.Device, _ *config.Config) (tun.Device, error) { return dev, nil }

func configureInterface(string, *config.Config, []netip.Prefix, []netip.Prefix) (func(), error) {
	return func() {}, errors.New("configuring interfaces is only implemented for Windows and Linux")
}
