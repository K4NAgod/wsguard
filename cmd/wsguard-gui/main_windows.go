// Command wsguard-gui is a window to manage wsguard's tunnels, much like the one of
// WireGuard. The tunnels themselves run in wsguard.exe, as a Windows service.
//
// Build it with: go build -ldflags "-H windowsgui -s -w" ./cmd/wsguard-gui
package main

//go:generate go run -C rsrc .

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/tailscale/walk"
	"golang.org/x/sys/windows"
)

func main() {
	if err := run(); err != nil {
		text, _ := windows.UTF16PtrFromString(err.Error())
		title, _ := windows.UTF16PtrFromString("wsguard")
		windows.MessageBox(0, text, title, windows.MB_ICONERROR)
		os.Exit(1)
	}
}

func run() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return elevate(exe)
	}
	shown, err := firstInstance()
	if err != nil || shown == 0 {
		return err
	}

	dir := filepath.Dir(exe)
	configs, err := configDir(dir)
	if err != nil {
		return err
	}
	kernel := service{exe: filepath.Join(dir, "wsguard.exe"), log: filepath.Join(dir, "wsguard.log")}
	if _, err := os.Stat(kernel.exe); err != nil {
		return errors.New("找不到 wsguard.exe，它应当和本程序在同一个目录")
	}
	app, err := walk.InitApp()
	if err != nil {
		return err
	}
	w, err := newWindow(store(configs), kernel, kernel.log)
	if err != nil {
		return err
	}
	if err := w.addTray(); err != nil {
		return err
	}
	defer w.tray.Dispose()
	go func() {
		for {
			if _, err := windows.WaitForSingleObject(shown, windows.INFINITE); err != nil {
				return
			}
			app.Synchronize(w.open)
		}
	}()
	go w.watch()
	w.open()
	app.Run()
	return nil
}

// elevate starts the program again as administrator, which controlling a service
// and reading the private keys need.
func elevate(exe string) error {
	const arg = "elevated"
	if len(os.Args) > 1 && os.Args[1] == arg {
		return errors.New("需要管理员权限")
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	args, _ := windows.UTF16PtrFromString(arg)
	err = windows.ShellExecute(0, verb, file, args, nil, windows.SW_SHOWNORMAL)
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return nil // the user said no
	}
	return err
}

// firstInstance returns an event that later instances set, to show the window of
// this one. It returns 0 if this is such a later instance.
func firstInstance() (windows.Handle, error) {
	name, _ := windows.UTF16PtrFromString(`Local\wsguard-gui`)
	h, err := windows.CreateEvent(nil, 0, 0, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return 0, windows.SetEvent(h)
	}
	return h, err
}

// configDir returns the directory of the configurations. The installer notes it
// down next to the program.
func configDir(dir string) (string, error) {
	if b, err := os.ReadFile(filepath.Join(dir, "wsguard-manage.cfg")); err == nil {
		return strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff")), nil
	}
	data, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	return filepath.Join(data, "wsguard"), err
}
