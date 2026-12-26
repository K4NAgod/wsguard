package main

import (
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
)

// serveUAPI lets other programs, such as a GUI, read the state of the tunnel, by the
// interface that WireGuard has for this. Only administrators can open it, and only a
// service can offer it.
func serveUAPI(name string, wg *device.Device, logger *device.Logger) (stop func()) {
	l, err := ipc.UAPIListen(name)
	if err != nil {
		logger.Verbosef("other programs cannot read the state of the tunnel: %v", err)
		return func() {}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go wg.IpcHandle(c)
		}
	}()
	return func() { l.Close() }
}
