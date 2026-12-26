package main

import (
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/internal/config"
	"github.com/tailscale/walk"
	"github.com/tailscale/win"
	"golang.org/x/sys/windows/svc"
)

// TestMain runs the message loop, which has to be on the main thread. The tests
// never show their windows.
func TestMain(m *testing.M) {
	app, err := walk.InitApp()
	if err != nil {
		panic(err)
	}
	go func() { app.Exit(m.Run()) }()
	os.Exit(app.Run())
}

func onUI(f func()) {
	done := make(chan struct{})
	walk.App().Synchronize(func() {
		defer close(done)
		f()
	})
	<-done
}

// fakeKernel stands for the service.
type fakeKernel struct {
	mu    sync.Mutex
	file  string
	fail  error
	calls []string
	since time.Time
}

func (k *fakeKernel) State() (string, svc.State, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.file == "" {
		return "", svc.Stopped, nil
	}
	return k.file, svc.Running, nil
}

func (k *fakeKernel) Start(file string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, "start")
	k.file = ""
	if k.fail == nil {
		k.file, k.since = file, time.Now()
	}
	return k.fail
}

func (k *fakeKernel) Stop() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, "stop")
	k.file = ""
	return nil
}

func (k *fakeKernel) Stats(string) (*stats, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	b, err := os.ReadFile(k.file)
	if err != nil {
		return nil, err
	}
	c, err := config.Parse(strings.NewReader(string(b)))
	if err != nil {
		return nil, err
	}
	n := uint64(time.Since(k.since).Milliseconds())
	return &stats{map[string]*peerStats{c.Peers[0].PublicKey: {k.since, n * 5000, n * 300}}}, nil
}

const testConfig = `[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.9.0.2/24
Token = secret
DNS = 1.1.1.1

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = wss://vpn.example.com/tunnel
PersistentKeepalive = 25
`

// testWindow is a window with a fake kernel, which answers yes to all questions.
type testWindow struct {
	*window
	*testing.T
	kernel   *fakeKernel
	messages []string
}

func newTestWindow(t *testing.T) *testWindow {
	dir := t.TempDir()
	w := &testWindow{T: t, kernel: &fakeKernel{}}
	var err error
	onUI(func() {
		if w.window, err = newWindow(store(dir), w.kernel, dir+"/wsguard.log"); err == nil {
			w.answer = func(m string) int { w.messages = append(w.messages, m); return walk.DlgCmdYes }
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { onUI(w.window.Dispose) })
	return w
}

// until waits for something to happen, and for actions to end.
func (w *testWindow) until(what string, ok func() bool) {
	w.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		done := false
		onUI(func() {
			w.update(w.query())
			done = !w.busy && ok()
		})
		if done {
			return
		}
		if time.Now().After(end) {
			w.Fatalf("%s: messages %q, calls %q", what, w.messages, w.kernel.calls)
		}
	}
}

// click does what a button does when it is pressed, which it cannot be in a hidden
// window. It does not wait for a dialog to end.
func click(b *walk.PushButton) {
	id := uint32(win.GetWindowLong(b.Handle(), win.GWL_ID))
	win.PostMessage(win.GetParent(b.Handle()), win.WM_COMMAND, uintptr(id&0xffff|win.BN_CLICKED<<16), uintptr(b.Handle()))
}

func TestTunnels(t *testing.T) {
	w := newTestWindow(t)
	from := t.TempDir()
	files := []string{from + "/home.conf", from + "/office.conf", from + "/broken.conf", from + "/a b.conf"}
	for i, text := range []string{testConfig, "\ufeff" + strings.ReplaceAll(testConfig, "\n", "\r\n"), "[Interface]\nAdress = 1\n", testConfig} {
		if err := os.WriteFile(files[i], []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	onUI(func() { w.importAll(files) })
	w.until("import", func() bool { return len(w.status.names) == 2 && w.selected() == "office" })
	if len(w.messages) != 1 || !strings.Contains(w.messages[0], "Adress") || !strings.Contains(w.messages[0], "a b") {
		t.Fatalf("import errors: %q", w.messages)
	}

	d := &w.details
	click(d.toggle)
	w.until("activate", func() bool {
		return d.state.Text() == "已激活" && d.toggle.Text() == "停用(&A)" &&
			strings.HasPrefix(d.peers[0].transfer.Text(), "已接收") && d.peers[0].handshake.Text() != "–"
	})
	if w.store.name(w.kernel.file) != "office" {
		t.Fatalf("active: %s", w.kernel.file)
	}
	onUI(func() { w.list.SetCurrentIndex(0) })
	w.until("the other one", func() bool { return d.state.Text() == "未激活" && d.toggle.Text() == "激活(&A)" })

	w.kernel.fail = errors.New("no driver")
	click(d.toggle)
	w.until("failure", func() bool { return len(w.messages) == 2 && w.messages[1] == "no driver" && w.status.active == "" })
	w.kernel.fail = nil

	click(d.toggle)
	w.until("activate again", func() bool { return w.status.of("home") == svc.Running })
	onUI(w.deleteSelected)
	w.until("delete", func() bool {
		return len(w.status.names) == 1 && w.selected() == "office" && w.status.active == ""
	})
	if last := w.kernel.calls[len(w.kernel.calls)-1]; last != "stop" {
		t.Fatalf("calls: %q", w.kernel.calls)
	}
	onUI(w.deleteSelected)
	w.until("empty", func() bool { return len(w.status.names) == 0 && w.selected() == "" })
}

func TestEditor(t *testing.T) {
	w := newTestWindow(t)
	walk.App().Synchronize(w.newTunnel)
	w.until("new", func() bool { return w.editor != nil && w.editor.key.Text() != "" })
	click(w.editor.save)
	w.until("no name", func() bool { return len(w.messages) == 1 })
	onUI(func() {
		w.editor.name.SetText("home")
		w.editor.text.SetText(strings.ReplaceAll(testConfig, "\n", "\r\n"))
	})
	if got := w.editor.key.Text(); got != publicKey(testConfig) {
		t.Fatalf("public key %s", got)
	}
	click(w.editor.save)
	w.until("saved", func() bool { return w.editor == nil && w.selected() == "home" })

	// An active tunnel starts again with what has changed, also under a new name.
	click(w.details.toggle)
	w.until("activate", func() bool { return w.status.of("home") == svc.Running })
	click(w.details.edit)
	w.until("edit", func() bool { return w.editor != nil })
	onUI(func() {
		w.editor.name.SetText("work")
		w.editor.text.SetText(strings.ReplaceAll(testConfig, "10.9.0.2", "10.9.0.7"))
	})
	click(w.editor.save)
	w.until("renamed", func() bool {
		return w.editor == nil && slices.Equal(w.status.names, []string{"work"}) && w.status.of("work") == svc.Running
	})
	if text, err := w.store.read("work"); err != nil || text != strings.ReplaceAll(testConfig, "10.9.0.2", "10.9.0.7") {
		t.Fatalf("saved %q %v", text, err)
	}

	click(w.details.edit)
	w.until("edit again", func() bool { return w.editor != nil })
	click(w.editor.cancel)
	w.until("canceled", func() bool { return w.editor == nil })
	if want := []string{"start", "start"}; !slices.Equal(w.kernel.calls, want) {
		t.Fatalf("calls: %q", w.kernel.calls)
	}
}
