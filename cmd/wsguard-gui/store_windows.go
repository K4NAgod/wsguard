package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unsafe"

	"github.com/K4NAgod/wsguard/internal/config"
	"golang.org/x/sys/windows"
)

// store is the directory of the configurations, with one file for each tunnel. The
// installer and "wsguard config" use the same one.
type store string

func (s store) path(name string) string { return filepath.Join(string(s), name+".conf") }

// name returns the tunnel that a configuration file belongs to, or "" if it is
// from somewhere else.
func (s store) name(file string) string {
	name := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	if !strings.EqualFold(s.path(name), filepath.Clean(file)) {
		return ""
	}
	return name
}

func (s store) list() (names []string, err error) {
	files, err := os.ReadDir(string(s))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	for _, f := range files {
		if name, ok := strings.CutSuffix(f.Name(), ".conf"); ok && !f.IsDir() && checkName(name) == nil {
			names = append(names, name)
		}
	}
	return names, err
}

func (s store) read(name string) (string, error) { return readText(s.path(name)) }

// readText returns a file without a byte order mark and carriage returns.
func readText(file string) (string, error) {
	b, err := os.ReadFile(file)
	return strings.ReplaceAll(strings.TrimPrefix(string(b), "\ufeff"), "\r\n", "\n"), err
}

// write saves a configuration under name, and removes the one called old, if that
// is another. It does not replace any other tunnel.
func (s store) write(old, name, text string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if _, err := config.Parse(strings.NewReader(text)); err != nil {
		return fmt.Errorf("配置有错误：%w", err)
	}
	if !strings.EqualFold(old, name) {
		if _, err := os.Stat(s.path(name)); err == nil {
			return fmt.Errorf("已有名为 %s 的隧道", name)
		}
	}
	if err := s.create(); err != nil {
		return err
	}
	tmp := filepath.Join(string(s), name+".conf.tmp")
	err := os.WriteFile(tmp, []byte(text), 0o600)
	if err == nil {
		err = os.Rename(tmp, s.path(name))
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if old != "" && !strings.EqualFold(old, name) {
		return s.remove(old)
	}
	return nil
}

func (s store) remove(name string) error { return os.Remove(s.path(name)) }

// create makes the directory. It holds private keys, so that only administrators
// and the service may open it.
func (s store) create() error {
	if _, err := os.Stat(string(s)); err == nil {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dir, err := windows.UTF16PtrFromString(string(s))
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := windows.CreateDirectory(dir, &sa); err != nil {
		return &fs.PathError{Op: "mkdir", Path: string(s), Err: err}
	}
	return nil
}

var validName = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,32}$`)

// checkName has the same rule as WireGuard: the name is also that of the network
// interface.
func checkName(name string) error {
	if !validName.MatchString(name) || !filepath.IsLocal(name) {
		return fmt.Errorf("隧道名称 %q 无效：只能用字母、数字和 _ = + . -，最多 32 个字符", name)
	}
	return nil
}
