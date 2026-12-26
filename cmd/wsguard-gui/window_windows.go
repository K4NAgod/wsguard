package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"github.com/tailscale/walk"
	. "github.com/tailscale/walk/declarative"
	"github.com/tailscale/win"
	"golang.org/x/sys/windows/svc"
)

// The icons in the program file; see rsrc.
const (
	iconActive = iota + 1
	iconInactive
	dotActive
	dotPending
	dotInactive
	iconCount = iota
)

var font = Font{Family: "Microsoft YaHei UI", PointSize: 9}

// window is the main window. All of it belongs to the UI thread, except for watch.
type window struct {
	*walk.MainWindow
	store  store
	kernel kernel
	log    logTail

	icons   [iconCount + 1]*walk.Icon
	tray    *walk.NotifyIcon
	list    *walk.TableView
	content *walk.Composite // shown if there are tunnels
	empty   *walk.Composite // shown if there are none
	delete  *walk.Action
	details details
	logView *walk.TextEdit

	tunnels tunnelList
	status  status
	busy    bool    // an action is running
	editor  *editor // while it is open

	answer func(message string) int // for tests, instead of message boxes
}

// status is what the kernel reported last.
type status struct {
	names  []string // all tunnels
	active string   // the one that runs, starts or stops
	state  svc.State
	stats  *stats // of the active tunnel, if it runs
	err    error
}

func (s status) of(name string) svc.State {
	if s.active != "" && strings.EqualFold(s.active, name) {
		return s.state
	}
	return svc.Stopped
}

// tunnelList is the model of the list.
type tunnelList struct {
	walk.TableModelBase
	w *window
}

func (l *tunnelList) RowCount() int              { return len(l.w.status.names) }
func (l *tunnelList) Value(row, _ int) any       { return l.w.status.names[row] }
func (l *tunnelList) Image(row int) any          { return l.w.dot(l.w.status.names[row]) }
func (w *window) dot(name string) (i *walk.Icon) { return w.icons[dotOf(w.status.of(name))] }

func dotOf(s svc.State) int {
	switch s {
	case svc.Running:
		return dotActive
	case svc.Stopped:
		return dotInactive
	}
	return dotPending
}

func stateText(s svc.State) string {
	switch s {
	case svc.Running:
		return "已激活"
	case svc.StartPending:
		return "正在激活"
	case svc.StopPending:
		return "正在停用"
	}
	return "未激活"
}

func newWindow(s store, k kernel, logName string) (*window, error) {
	w := &window{store: s, kernel: k, log: logTail{name: logName}}
	w.tunnels.w = w
	for i := 1; i <= iconCount; i++ {
		size := walk.Size{Width: 16, Height: 16}
		if i == iconActive {
			size = walk.Size{Width: 32, Height: 32}
		}
		var err error
		if w.icons[i], err = walk.NewIconFromResourceIdWithSize(i, size); err != nil {
			return nil, err
		}
	}
	var tunnels, log *walk.TabPage
	err := MainWindow{
		AssignTo: &w.MainWindow,
		Title:    "wsguard",
		Icon:     w.icons[iconActive],
		Font:     font,
		Size:     Size{Width: 820, Height: 600},
		MinSize:  Size{Width: 640, Height: 420},
		Layout:   VBox{Margins: Margins{Left: 6, Top: 6, Right: 6, Bottom: 6}},
		Children: []Widget{TabWidget{
			OnCurrentIndexChanged: func() { w.followLog() },
			Pages: []TabPage{
				{AssignTo: &tunnels, Title: "隧道", Layout: HBox{Alignment: AlignHNearVNear}},
				{AssignTo: &log, Title: "日志", Layout: VBox{}},
			},
		}},
	}.Create()
	if err != nil {
		return nil, err
	}
	// The pages are filled only now that they belong to the window: the library does
	// not give buttons a number before, and then they do nothing.
	for _, c := range []struct {
		page *walk.TabPage
		Widget
	}{
		{tunnels, Composite{
			Layout: VBox{MarginsZero: true, SpacingZero: true}, MinSize: Size{Width: 200}, MaxSize: Size{Width: 200},
			Children: []Widget{
				TableView{
					AssignTo: &w.list, Model: &w.tunnels, HeaderHidden: true, LastColumnStretched: true,
					Columns:               []TableViewColumn{{}},
					OnCurrentIndexChanged: w.showDetails,
					OnItemActivated:       w.toggleSelected,
				},
				// A tool bar goes to the top of its parent, so it needs one of its own.
				Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
					ToolBar{ButtonStyle: ToolBarButtonTextOnly, Items: []MenuItem{
						Menu{Text: "添加隧道", Items: []MenuItem{
							Action{Text: "从文件导入…(&I)", OnTriggered: w.importFiles},
							Action{Text: "新建空隧道…(&N)", OnTriggered: w.newTunnel},
						}},
						Separator{},
						Action{AssignTo: &w.delete, Text: "删除", OnTriggered: w.deleteSelected},
					}},
					HSpacer{},
				}},
			},
		}},
		{tunnels, Composite{
			AssignTo: &w.content, Layout: VBox{MarginsZero: true},
			Children: []Widget{
				ScrollView{Layout: VBox{MarginsZero: true}, Children: []Widget{
					Composite{AssignTo: &w.details.box, Layout: VBox{MarginsZero: true}},
					VSpacer{},
				}},
				Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
					HSpacer{},
					PushButton{AssignTo: &w.details.edit, Text: "编辑(&E)", OnClicked: w.editSelected},
				}},
			},
		}},
		{tunnels, Composite{
			AssignTo: &w.empty, Layout: VBox{}, Visible: false,
			Children: []Widget{
				VSpacer{},
				Composite{Layout: HBox{}, Children: []Widget{
					HSpacer{},
					PushButton{Text: "从文件导入隧道", MinSize: Size{Width: 180, Height: 36}, OnClicked: w.importFiles},
					HSpacer{},
				}},
				VSpacer{},
			},
		}},
		{log, TextEdit{
			AssignTo: &w.logView, ReadOnly: true, VScroll: true, MaxLength: 8 << 20,
			Font: Font{Family: "Consolas", PointSize: 9},
		}},
	} {
		if err := c.Create(NewBuilder(c.page)); err != nil {
			return nil, err
		}
	}
	// The library adds a tool bar of its own, which covers the tabs.
	w.ToolBar().SetVisible(false)
	// The library selects the whole text of the first tab stop when a page opens.
	h := w.logView.Handle()
	win.SetWindowLong(h, win.GWL_STYLE, win.GetWindowLong(h, win.GWL_STYLE)&^win.WS_TABSTOP)
	// Closing the window leaves the icon in the notification area.
	w.Closing().Attach(func(canceled *bool, _ walk.CloseReason) {
		*canceled = true
		w.Hide()
	})
	w.update(w.query())
	return w, nil
}

func (w *window) open() {
	w.Show()
	if win.IsIconic(w.Handle()) {
		win.ShowWindow(w.Handle(), win.SW_RESTORE)
	}
	win.SetForegroundWindow(w.Handle())
}

func (w *window) addTray() (err error) {
	if w.tray, err = walk.NewNotifyIcon(); err != nil {
		return err
	}
	w.tray.MouseDown().Attach(func(_, _ int, b walk.MouseButton) {
		if b == walk.LeftButton {
			w.open()
		}
	})
	w.tray.ShowingContextMenu().Attach(func() bool {
		w.fillTrayMenu()
		return true
	})
	w.showTray()
	return w.tray.SetVisible(true)
}

func (w *window) fillTrayMenu() {
	actions := w.tray.ContextMenu().Actions()
	actions.Clear()
	add := func(text string, f func()) *walk.Action {
		a := walk.NewAction()
		a.SetText(text)
		if f != nil {
			a.Triggered().Attach(f)
		}
		actions.Add(a)
		return a
	}
	for _, name := range w.status.names {
		a := add(name, func() { w.toggle(name) })
		state := w.status.of(name)
		a.SetChecked(state == svc.Running)
		a.SetEnabled(!w.busy && (state == svc.Running || state == svc.Stopped))
	}
	if len(w.status.names) > 0 {
		actions.Add(walk.NewSeparatorAction())
	}
	add("打开 wsguard", w.open)
	exit := "退出"
	if w.status.active != "" {
		exit = "退出（隧道继续运行）"
	}
	add(exit, w.exit)
}

func (w *window) exit() {
	if w.editor != nil {
		w.editor.Cancel() // the library cannot quit with a dialog open
	}
	walk.App().Synchronize(func() { walk.App().Exit(0) })
}

func (w *window) showTray() {
	if w.tray == nil {
		return
	}
	icon, text := w.icons[iconInactive], "wsguard：未激活"
	if w.status.active != "" {
		text = fmt.Sprintf("wsguard：%s %s", w.status.active, stateText(w.status.state))
		if w.status.state == svc.Running {
			icon = w.icons[iconActive]
		}
	}
	w.tray.SetIcon(icon)
	w.tray.SetToolTip(text)
}

// watch keeps the window up to date. Others can change the tunnels too: the
// installer, "wsguard config" and the service manager.
func (w *window) watch() {
	for range time.Tick(time.Second) {
		s := w.query()
		walk.App().Synchronize(func() { w.update(s) })
	}
}

func (w *window) query() (s status) {
	var file string
	var errList error
	s.names, errList = w.store.list()
	file, s.state, s.err = w.kernel.State()
	s.err = errors.Join(errList, s.err)
	if file == "" {
		return s
	}
	s.active = w.store.name(file)
	if s.active == "" {
		s.active = filepath.Base(file) // from another directory
	} else if s.state == svc.Running {
		s.stats, _ = w.kernel.Stats(s.active) // an older wsguard.exe has none
	}
	return s
}

func (w *window) update(s status) {
	old, selected := w.status, w.selected()
	w.status = s
	if !slices.Equal(old.names, s.names) || old.active != s.active || old.state != s.state {
		w.tunnels.PublishRowsReset()
		i := slices.Index(s.names, selected)
		if i < 0 {
			i = slices.IndexFunc(s.names, func(n string) bool { return s.of(n) != svc.Stopped })
		}
		if i < 0 && len(s.names) > 0 {
			i = 0
		}
		w.list.SetCurrentIndex(i)
		w.showTray()
	}
	w.content.SetVisible(len(s.names) > 0)
	w.empty.SetVisible(len(s.names) == 0)
	w.showDetails()
	w.showLog()
}

func (w *window) selected() string {
	if i := w.list.CurrentIndex(); i >= 0 && i < len(w.status.names) {
		return w.status.names[i]
	}
	return ""
}

func (w *window) selectTunnel(name string) {
	w.update(w.query())
	if i := slices.Index(w.status.names, name); i >= 0 {
		w.list.SetCurrentIndex(i)
	}
}

// followLog goes to the end of the log.
func (w *window) followLog() {
	if w.logView == nil {
		return // the window is still being made
	}
	end := w.logView.TextLength()
	w.logView.SetTextSelection(end, end)
	w.logView.ScrollToCaret()
}

// showLog adds what is new, unless the user has scrolled up or selected something.
func (w *window) showLog() {
	si := win.SCROLLINFO{FMask: win.SIF_RANGE | win.SIF_PAGE | win.SIF_POS}
	si.CbSize = uint32(unsafe.Sizeof(si))
	win.GetScrollInfo(w.logView.Handle(), win.SB_VERT, &si)
	if from, to := w.logView.TextSelection(); from != to || si.NPos+int32(si.NPage) < si.NMax {
		return
	}
	if w.logView.TextLength() > 4<<20 {
		w.log.pos = 0
	}
	text, reset := w.log.next()
	if reset {
		w.logView.SetText("")
	}
	if text != "" {
		w.logView.AppendText(text)
	}
}

// do runs something that can take a while, without blocking the window.
func (w *window) do(f func() error) {
	if w.busy {
		return
	}
	w.busy = true
	w.showDetails()
	go func() {
		err := f()
		s := w.query()
		walk.App().Synchronize(func() {
			w.busy = false
			w.update(s)
			w.report(err)
		})
	}()
}

func (w *window) report(err error) {
	if err != nil {
		w.message(w, err.Error(), walk.MsgBoxIconError)
	}
}

func (w *window) message(owner walk.Form, text string, style walk.MsgBoxStyle) int {
	if w.answer != nil {
		return w.answer(text)
	}
	if !owner.Visible() {
		owner = nil
	}
	return walk.MsgBox(owner, "wsguard", text, style)
}

func (w *window) toggleSelected() { w.toggle(w.selected()) }

func (w *window) toggle(name string) {
	if name == "" {
		return
	}
	switch w.status.of(name) {
	case svc.Stopped:
		w.do(func() error { return w.kernel.Start(w.store.path(name)) })
	case svc.Running:
		w.do(w.kernel.Stop)
	}
}

func (w *window) importFiles() {
	dlg := walk.FileDialog{Title: "导入隧道", Filter: "配置文件 (*.conf)|*.conf|所有文件 (*.*)|*.*"}
	if ok, err := dlg.ShowOpenMultiple(w); err != nil || !ok {
		w.report(err)
		return
	}
	w.importAll(dlg.FilePaths)
}

func (w *window) importAll(files []string) {
	var errs []error
	last := ""
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), filepath.Ext(f))
		text, err := readText(f)
		if err == nil {
			err = w.store.write("", name, text)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s：%w", filepath.Base(f), err))
			continue
		}
		last = name
	}
	w.selectTunnel(last)
	w.report(errors.Join(errs...))
}

func (w *window) newTunnel() {
	if name, ok := w.edit("", newConfig()); ok {
		w.selectTunnel(name)
	}
}

func (w *window) editSelected() {
	old := w.selected()
	text, err := w.store.read(old)
	if err != nil {
		w.report(err)
		return
	}
	name, ok := w.edit(old, text)
	if !ok {
		return
	}
	active := w.status.of(old) != svc.Stopped
	w.selectTunnel(name)
	if active {
		w.do(func() error { return w.kernel.Start(w.store.path(name)) })
	}
}

func (w *window) deleteSelected() {
	name := w.selected()
	if name == "" || w.busy {
		return
	}
	text := fmt.Sprintf("确定删除隧道 %s 吗？它的配置和密钥无法恢复。", name)
	if w.message(w, text, walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2) != walk.DlgCmdYes {
		return
	}
	active := w.status.of(name) != svc.Stopped
	w.do(func() error {
		if active {
			if err := w.kernel.Stop(); err != nil {
				return err
			}
		}
		return w.store.remove(name)
	})
}
