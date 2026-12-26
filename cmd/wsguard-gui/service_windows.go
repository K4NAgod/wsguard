package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// kernel runs the tunnels. The window only knows this interface, so that tests can
// do without a service.
type kernel interface {
	// State returns the configuration file in use, if any.
	State() (file string, state svc.State, err error)
	// Start switches to a configuration, now and when Windows starts.
	Start(file string) error
	// Stop ends the tunnel, and does not let it start again with Windows.
	Stop() error
	Stats(tunnel string) (*stats, error)
}

const serviceName = "wsguard"

// service runs wsguard.exe as the Windows service that the installer registers too,
// so that both can be used side by side. As with WireGuard, there is one tunnel at
// a time, and an inactive tunnel has no service.
type service struct{ exe, log string }

func (s service) open(f func(*mgr.Mgr, *mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	h, err := m.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return f(m, nil)
	}
	if err != nil {
		return err
	}
	defer h.Close()
	return f(m, h)
}

func (s service) State() (file string, state svc.State, err error) {
	state = svc.Stopped
	err = s.open(func(_ *mgr.Mgr, h *mgr.Service) error {
		if h == nil {
			return nil
		}
		st, err := h.Query()
		if err != nil || st.State == svc.Stopped {
			return err
		}
		c, err := h.Config()
		if err != nil {
			return err
		}
		args, err := windows.DecomposeCommandLine(c.BinaryPathName)
		if err != nil {
			return err
		}
		file, state = args[len(args)-1], st.State
		return nil
	})
	return file, state, err
}

func (s service) Start(file string) error {
	// The service has all rights, so other users must not be able to change what it runs.
	for _, f := range []string{filepath.Dir(s.exe), s.exe, filepath.Join(filepath.Dir(s.exe), "wintun.dll")} {
		if err := adminOnly(f); err != nil {
			return err
		}
	}
	var before int64
	if fi, err := os.Stat(s.log); err == nil {
		before = fi.Size()
	}
	return s.open(func(m *mgr.Mgr, h *mgr.Service) (err error) {
		if h != nil {
			c, err := h.Config()
			if err != nil {
				return err
			}
			if !strings.Contains(strings.ToLower(c.BinaryPathName), "wsguard.exe") {
				return fmt.Errorf("已有另一个名为 %s 的服务，请先处理它", serviceName)
			}
			if err := stop(h); err != nil {
				return err
			}
		} else {
			h, err = create(m, s.exe)
			if err != nil {
				return err
			}
			defer h.Close()
		}
		c, err := h.Config()
		if err != nil {
			return err
		}
		c.BinaryPathName = fmt.Sprintf(`"%s" up -log "%s" "%s"`, s.exe, s.log, file)
		c.StartType = mgr.StartAutomatic
		if err := h.UpdateConfig(c); err != nil {
			return err
		}
		// If it fails later, start it again.
		if err := h.SetRecoveryActions(slices.Repeat([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}, 3), 86400); err != nil {
			return err
		}
		if err := h.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
			return err
		}
		if err = h.Start(); err == nil {
			err = wait(h, svc.Running, time.Minute)
		}
		if err != nil {
			stop(h)
			h.Delete()
			return fmt.Errorf("隧道无法启动：%w\n\n%s", err, tail(s.log, before))
		}
		return nil
	})
}

func (s service) Stop() error {
	return s.open(func(_ *mgr.Mgr, h *mgr.Service) error {
		if h == nil {
			return nil
		}
		if err := stop(h); err != nil {
			return err
		}
		return h.Delete()
	})
}

// create waits for a service that is being deleted: something may still have it open.
func create(m *mgr.Mgr, exe string) (h *mgr.Service, err error) {
	for range 20 {
		h, err = m.CreateService(serviceName, exe, mgr.Config{
			StartType:    mgr.StartAutomatic,
			DisplayName:  "wsguard",
			Description:  "wsguard tunnel",
			Dependencies: []string{"Tcpip"},
		})
		if !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	return h, err
}

func stop(h *mgr.Service) error {
	_, err := h.Control(svc.Stop)
	if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return nil
	}
	if err != nil {
		return err
	}
	return wait(h, svc.Stopped, 20*time.Second)
}

func wait(h *mgr.Service, want svc.State, limit time.Duration) error {
	for end := time.Now().Add(limit); ; time.Sleep(200 * time.Millisecond) {
		st, err := h.Query()
		switch {
		case err != nil:
			return err
		case st.State == want:
			return nil
		case st.State == svc.Stopped:
			return errors.New("服务已退出")
		case time.Now().After(end):
			return errors.New("服务没有及时响应")
		}
	}
}

// adminOnly returns an error if ordinary users can change a file or directory. The
// installer has the same rule.
func adminOnly(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s：%w", path, err)
	}
	unsafePath := fmt.Errorf("普通用户可以改写 %s，用它运行系统服务不安全。请用 install.ps1 安装到 Program Files", path)
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return unsafePath
	}
	trusted := []string{
		"S-1-5-18",     // SYSTEM
		"S-1-5-32-544", // Administrators
		"S-1-3-0",      // CREATOR OWNER
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
	}
	const write = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | fileDeleteChild |
		windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_ALL | windows.GENERIC_WRITE
	for i := range uint32(acl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask&write == 0 {
			continue
		}
		if sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)); !slices.Contains(trusted, sid.String()) {
			return unsafePath
		}
	}
	return nil
}

const fileDeleteChild = 0x40
