package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/K4NAgod/wsguard/httpbind"
	"github.com/K4NAgod/wsguard/internal/config"
	"github.com/tailscale/walk"
	. "github.com/tailscale/walk/declarative"
	"github.com/tailscale/win"
	"golang.org/x/sys/windows/svc"
)

// details shows the selected tunnel.
type details struct {
	box    *walk.Composite
	shown  string // the tunnel and the text that box was made for
	valid  bool
	icon   *walk.ImageView
	state  *walk.Label
	toggle *walk.PushButton
	edit   *walk.PushButton
	peers  []peerView
}

type peerView struct {
	key                 string
	handshake, transfer *walk.LineEdit
}

func (w *window) showDetails() {
	d := &w.details
	name := w.selected()
	w.delete.SetEnabled(name != "" && !w.busy)
	d.edit.SetEnabled(name != "" && !w.busy)
	if name == "" {
		return
	}
	text, err := w.store.read(name)
	if shown := name + "\n" + text; shown != d.shown {
		d.shown = shown
		d.box.SetSuspended(true)
		w.buildDetails(name, text, err)
		d.box.SetSuspended(false)
	}

	state := w.status.of(name)
	setImage(d.icon, w.dot(name))
	setText(d.state, stateText(state))
	setText(d.toggle, map[bool]string{true: "激活(&A)", false: "停用(&A)"}[state == svc.Stopped || state == svc.StartPending])
	d.toggle.SetEnabled(!w.busy && (state == svc.Stopped && d.valid || state == svc.Running))
	for _, p := range d.peers {
		handshake, transfer := "", ""
		if state == svc.Running && w.status.stats != nil {
			if s := w.status.stats.peers[p.key]; s != nil {
				handshake = "还没有"
				if !s.handshake.IsZero() {
					handshake = formatAgo(time.Since(s.handshake))
				}
				transfer = fmt.Sprintf("已接收 %s，已发送 %s", formatBytes(s.rx), formatBytes(s.tx))
			}
		}
		setText(p.handshake, orDash(handshake))
		setText(p.transfer, orDash(transfer))
	}
}

func orDash(s string) string {
	if s == "" {
		return "–"
	}
	return s
}

// setText leaves a text alone that is the same, and with it the user's selection.
func setText(t interface {
	Text() string
	SetText(string) error
}, text string) {
	if t.Text() != text {
		t.SetText(text)
	}
}

func setImage(v *walk.ImageView, i *walk.Icon) {
	if v.Image() != walk.Image(i) {
		v.SetImage(i)
	}
}

func (w *window) buildDetails(name, text string, err error) {
	d := &w.details
	for d.box.Children().Len() > 0 {
		d.box.Children().At(0).Dispose()
	}
	d.peers = nil
	cfg := &config.Config{}
	if err == nil {
		if c, e := config.Parse(strings.NewReader(text)); e == nil {
			cfg = c
		} else {
			err = e
		}
	}
	d.valid = err == nil

	iface := rows{
		label("状态"),
		Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
			ImageView{AssignTo: &d.icon}, Label{AssignTo: &d.state}, HSpacer{},
		}},
	}
	if err != nil {
		iface.add("配置有错误", err.Error())
	}
	iface.add("公钥", publicKey(text))
	iface.add("地址", join(cfg.Addresses))
	iface.add("DNS 服务器", join(cfg.DNS))
	if err == nil {
		mtu := cfg.MTU
		if mtu == 0 {
			mtu = httpbind.MTU
		}
		iface.add("MTU", strconv.Itoa(mtu))
	}
	if cfg.Connections > 1 {
		iface.add("连接数", strconv.Itoa(cfg.Connections))
	}
	iface.add("监听", cfg.Listen)
	iface.add("监听（反向代理）", cfg.ProxyListen)
	iface = append(iface, HSpacer{}, Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
		PushButton{AssignTo: &d.toggle, OnClicked: w.toggleSelected}, HSpacer{},
	}})

	groups := []GroupBox{{Title: "接口：" + name, Layout: Grid{Columns: 2}, Children: iface}}
	d.peers = make([]peerView, len(cfg.Peers))
	for i, p := range cfg.Peers {
		v := &d.peers[i]
		v.key = p.PublicKey
		var peer rows
		peer.add("公钥", base64Key(p.PublicKey))
		if p.PresharedKey != "" {
			peer.add("预共享密钥", "已启用")
		}
		peer.add("服务器", p.Endpoint)
		peer.add("允许的 IP", join(p.AllowedIPs))
		if p.Keepalive > 0 {
			peer.add("保活间隔", fmt.Sprintf("%d 秒", p.Keepalive))
		}
		peer = append(peer,
			label("最近握手"), value("", &v.handshake),
			label("传输数据"), value("", &v.transfer))
		groups = append(groups, GroupBox{Title: "对端", Layout: Grid{Columns: 2}, Children: peer})
	}
	for _, g := range groups {
		if err := g.Create(NewBuilder(d.box)); err != nil {
			panic(err) // Windows is out of handles
		}
	}
	// Take the borders off the values.
	for i := range d.box.Children().Len() {
		fields := d.box.Children().At(i).(*walk.GroupBox).Children()
		for j := range fields.Len() {
			if f, ok := fields.At(j).(*walk.LineEdit); ok {
				h := f.Handle()
				win.SetWindowLong(h, win.GWL_EXSTYLE, win.GetWindowLong(h, win.GWL_EXSTYLE)&^win.WS_EX_CLIENTEDGE)
				win.SetWindowPos(h, 0, 0, 0, 0, 0, win.SWP_NOMOVE|win.SWP_NOSIZE|win.SWP_NOZORDER|win.SWP_NOACTIVATE|win.SWP_FRAMECHANGED)
			}
		}
	}
}

// rows are the children of a grid with a label and a value in each row.
type rows []Widget

func (r *rows) add(name, text string) {
	if text != "" {
		*r = append(*r, label(name), value(text, nil))
	}
}

func label(text string) Label {
	return Label{Text: text + "：", TextAlignment: AlignFar, MinSize: Size{Width: 100}}
}

// value is a text field, so that it can be copied, but does not look like one.
func value(text string, assign **walk.LineEdit) LineEdit {
	return LineEdit{
		AssignTo: assign, Text: text, ReadOnly: true, MaxSize: Size{Height: 18},
		Background: SystemColorBrush{Color: walk.SysColorWindow},
	}
}

func join[T fmt.Stringer](list []T) string {
	var out []string
	for _, v := range list {
		out = append(out, v.String())
	}
	return strings.Join(out, ", ")
}
