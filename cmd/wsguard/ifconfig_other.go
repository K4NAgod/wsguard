//go:build !windows && !linux

package main

import (
	"errors"
	"net/netip"
)

func configureInterface(string, int, []netip.Prefix, []netip.Prefix) error {
	return errors.New("configuring interfaces is only implemented for Windows and Linux")
}
