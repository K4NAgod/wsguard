//go:build !windows

package main

import "golang.zx2c4.com/wireguard/device"

func serveUAPI(string, *device.Device, *device.Logger) (stop func()) { return func() {} }
