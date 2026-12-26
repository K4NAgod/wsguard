package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/K4NAgod/wsguard/internal/config"
	"github.com/K4NAgod/wsguard/internal/selfcert"
)

func cmdConfig(args []string) error {
	fs := flag.NewFlagSet("config", flag.ExitOnError)
	dir := fs.String("dir", ".", "directory to look for configuration files in")
	fs.Parse(args)
	w := &wizard{in: bufio.NewReader(os.Stdin), out: os.Stdout, files: map[string]string{}}
	file := fs.Arg(0)
	if fs.NArg() > 1 {
		return errors.New("config takes at most one configuration file")
	}
	if file == "" {
		var err error
		if file, err = w.pick(*dir); err != nil {
			return err
		}
	}
	return w.edit(file)
}

// pick asks for one of the configuration files in dir.
func (w *wizard) pick(dir string) (string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.conf"))
	if err != nil {
		return "", err
	}
	if len(files) == 0 {
		return "", fmt.Errorf("%s 中没有配置文件，请先运行 wsguard init", dir)
	}
	if len(files) == 1 {
		return files[0], nil
	}
	// The machine's own configuration comes first.
	own := func(f string) bool { b := filepath.Base(f); return b == "server.conf" || b == "client.conf" }
	slices.SortStableFunc(files, func(a, b string) int {
		switch {
		case own(a) == own(b):
			return strings.Compare(a, b)
		case own(a):
			return -1
		}
		return 1
	})
	return files[w.choose("要修改的配置", files...)], w.err
}

// editor changes one configuration file, and the files of its clients that are
// in the same directory. Every change is written at once.
type editor struct {
	*wizard
	name string // in w.dir
	c    confFile
	cfg  *config.Config // c, parsed
}

func (w *wizard) edit(file string) error {
	file, err := filepath.Abs(file)
	if err == nil {
		file, err = filepath.EvalSymlinks(file)
	}
	if err != nil {
		return err
	}
	w.dir = filepath.Dir(file)
	e := &editor{wizard: w, name: filepath.Base(file)}
	if err := e.load(); err != nil {
		return err
	}
	for {
		options := []string{"查看配置（隐藏密钥）", "修改设置"}
		if e.server() {
			options = append(options, "添加客户端", "删除客户端")
		}
		options = append(options, "完成")
		n := w.chooseOr(len(options)-1, file, options...)
		if w.err != nil {
			return w.err
		}
		switch options[n] {
		case "查看配置（隐藏密钥）":
			e.show()
		case "修改设置":
			e.change()
		case "添加客户端":
			e.addClient()
		case "删除客户端":
			e.removeClient()
		default:
			return nil
		}
		if w.err != nil {
			return w.err
		}
		if len(w.files) > 0 {
			if err := w.write(); err != nil {
				return err
			}
			for _, n := range w.notes {
				w.say("* %s", n)
			}
			w.notes = nil
			if err := e.load(); err != nil {
				return err
			}
		}
	}
}

func (e *editor) load() error {
	b, err := os.ReadFile(filepath.Join(e.dir, e.name))
	if err != nil {
		return err
	}
	e.c = newConfFile(string(b))
	if e.cfg, err = parse(e.c); err != nil {
		return fmt.Errorf("%s: %w", e.name, err)
	}
	return nil
}

func parse(c confFile) (*config.Config, error) { return config.Parse(strings.NewReader(c.String())) }

func (e *editor) server() bool { return e.cfg.Listen != "" || e.cfg.ProxyListen != "" }

// stage puts a changed e.c among the files to write.
func (e *editor) stage() { e.files[e.name] = e.c.String() }

func (e *editor) show() {
	e.say("")
	for _, l := range e.c {
		switch k, v := split(l); k {
		case "privatekey", "presharedkey", "token":
			if v != "" {
				l = l[:strings.Index(l, "=")+1] + " （已隐藏）"
			}
		}
		e.say("  %s", l)
	}
	e.say("\n本机公钥（对端 [Peer] 的 PublicKey 必须与它相同）：%s", publicKey(e.cfg.PrivateKey))
}

const (
	certificateItem = "TLS 证书"
	ipv6Item        = "隧道 IPv6 网段"
)

// ipv6 returns the IPv6 network of the tunnel, or the zero prefix.
func (e *editor) ipv6() netip.Prefix {
	for _, a := range e.cfg.Addresses {
		if a.Addr().Is6() {
			return a.Masked()
		}
	}
	return netip.Prefix{}
}

func (e *editor) change() {
	header := e.c.iface()
	keys := []string{"Address", "MTU", "Token"}
	if e.server() {
		keys = append(keys, "Listen", "ProxyListen", "Protocols", "Path", certificateItem, "NAT")
		if e.cfg.Addresses[0].Addr().Is4() {
			keys = append(keys, ipv6Item)
		}
	} else {
		keys = append(keys, "CertSHA256", "DNS", "Connections", "TryPaths", "DirectUDPPorts")
	}
	split := len(keys) // the rest belong to the peer
	peers := e.c.peers()
	if !e.server() && len(peers) > 0 {
		keys = append(keys, "Endpoint", "PublicKey", "AllowedIPs", "PersistentKeepalive")
	}
	peer := 0
	if len(keys) > split {
		if len(peers) > 1 {
			var names []string
			for _, h := range peers {
				names = append(names, e.c.get(h, "Endpoint"))
			}
			peer = peers[max(0, e.choose("哪一个对端", names...))]
		} else {
			peer = peers[0]
		}
	}
	section := func(i int) int {
		if i < split {
			return header
		}
		return peer
	}

	var options []string
	for i, k := range keys {
		v := e.c.get(section(i), k)
		switch {
		case k == certificateItem:
			v = e.cfg.Cert
		case k == ipv6Item:
			if v = "（无）"; e.ipv6().IsValid() {
				v = e.ipv6().String()
			}
		case k == "Token" && v != "":
			v = "（已设置）"
		}
		if v == "" {
			v = "（默认）"
		}
		options = append(options, k+" = "+v)
	}
	n := e.chooseOr(len(options), "要修改哪一项", append(options, "返回")...)
	if e.err != nil || n == len(options) {
		return
	}
	key, header := keys[n], section(n)
	if key == certificateItem {
		e.changeCertificate()
		return
	}
	if key == ipv6Item {
		e.changeIPv6()
		return
	}

	old := e.c.get(header, key)
	try := func(v string) confFile {
		if v == "-" {
			v = ""
		}
		return e.c.set(header, key, v)
	}
	check := func(v string) error {
		if v == "" || v == old {
			return nil
		}
		if v != "-" {
			if err := checkValue(key, v); err != nil {
				return err
			}
		}
		cfg, err := parse(try(v))
		if err == nil && e.server() && cfg.Listen == "" && cfg.ProxyListen == "" {
			err = errors.New("Listen 和 ProxyListen 至少要保留一个")
		}
		return err
	}
	question := "新的 " + key + "（回车不变，- 恢复默认）"
	if key == "Token" {
		question = "新的 Token（回车不变，- 删除，random 随机生成）"
	}
	v := e.ask(question, "", check)
	if e.err != nil || v == "" || v == old {
		return
	}
	if key == "Token" && v == "random" {
		v = rand.Text()
	}
	before := e.cfg
	e.c = try(v)
	e.cfg, _ = parse(e.c) // checked above
	if e.server() {
		e.sync(key, before)
	}
	e.stage()
}

// checkValue checks what config.Parse leaves to others.
func checkValue(key, v string) error {
	switch key {
	case "Listen", "ProxyListen":
		_, port, err := net.SplitHostPort(v)
		if err != nil {
			return errors.New("格式应为 :443 或 127.0.0.1:8080")
		}
		return checkPort(port)
	case "CertSHA256":
		_, err := selfcert.PinnedConfig(v)
		return err
	case "Endpoint":
		return checkEndpoint(v)
	}
	return nil
}

// sync carries a server's changed setting over to its clients' files.
func (e *editor) sync(key string, before *config.Config) {
	var n int
	switch key {
	case "Token":
		n = e.eachClient(func(c confFile) confFile { return c.set(c.iface(), "Token", e.cfg.Token) })
	case "Path":
		n = e.eachEndpoint(func(u *url.URL) { u.Path = e.cfg.Path })
	case "NAT":
		if e.cfg.NAT {
			e.notes = append(e.notes, "客户端要使用全局代理，还需把它的 AllowedIPs 改为 "+everything+"，并设置 DNS。")
		}
		return
	case "Protocols":
		if e.cfg.Listen == "" {
			return
		}
		n = e.eachEndpoint(func(u *url.URL) {
			switch {
			case u.Scheme == "wss":
			case e.cfg.H2 && !e.cfg.H3:
				u.Scheme = "h2"
			case e.cfg.H3 && !e.cfg.H2 && e.cfg.ProxyListen == "":
				u.Scheme = "h3"
			default:
				u.Scheme = "https"
			}
		})
	case "Listen":
		_, from, _ := net.SplitHostPort(before.Listen)
		_, to, _ := net.SplitHostPort(e.cfg.Listen)
		if from == "" || to == "" || from == to {
			return
		}
		n = e.eachEndpoint(func(u *url.URL) {
			if port := u.Port(); port == from || port == "" && from == "443" {
				u.Host = authority(u.Hostname(), to)
			}
		})
		e.notes = append(e.notes, "防火墙需要放行新的端口。")
	case "Address":
		e.notes = append(e.notes, "客户端的 Address 和 AllowedIPs 没有改动，请确认它们仍与服务端一致。")
		return
	default:
		return
	}
	e.noteClients(n)
}

func (e *editor) noteClients(updated int) {
	if missing := len(e.cfg.Peers) - updated; missing > 0 {
		e.notes = append(e.notes, fmt.Sprintf("有 %d 个客户端的配置不在这个目录中，需要手动作同样的修改。", missing))
	}
	if updated > 0 {
		e.notes = append(e.notes, "客户端配置已同步修改，请重新发给对应的设备。")
	}
}

// eachClient changes the client files in the directory that belong to this
// server. It returns their number.
func (e *editor) eachClient(f func(confFile) confFile) (n int) {
	for name, c := range e.clients() {
		e.files[name] = f(c).String()
		n++
	}
	return n
}

func (e *editor) eachEndpoint(f func(*url.URL)) int {
	change := func(c confFile, header int, key string) confFile {
		u, err := url.Parse(c.get(header, key))
		if err != nil || u.Host == "" {
			return c
		}
		f(u)
		return c.set(header, key, u.String())
	}
	e.c = change(e.c, e.c.iface(), clientEndpoint)
	return e.eachClient(func(c confFile) confFile { return change(c, c.peers()[0], "Endpoint") })
}

// clients returns the files in the directory of peers of this server.
func (e *editor) clients() map[string]confFile {
	out := map[string]confFile{}
	files, _ := filepath.Glob(filepath.Join(e.dir, "*.conf"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil || filepath.Base(f) == e.name {
			continue
		}
		c := newConfFile(string(b))
		cfg, err := parse(c)
		if err != nil || len(cfg.Peers) != 1 || keyText(cfg.Peers[0].PublicKey) != publicKey(e.cfg.PrivateKey) {
			continue
		}
		if slices.ContainsFunc(e.cfg.Peers, func(p config.Peer) bool { return keyText(p.PublicKey) == publicKey(cfg.PrivateKey) }) {
			out[filepath.Base(f)] = c
		}
	}
	return out
}

func (e *editor) changeCertificate() {
	endpoint := e.endpoint()
	if e.err != nil {
		return
	}
	u, _ := url.Parse(endpoint)
	cert, key, pin := e.certificate(u.Hostname())
	if e.err != nil {
		return
	}
	e.c = e.c.set(e.c.iface(), "Cert", cert)
	e.c = e.c.set(e.c.iface(), "Key", key)
	e.noteClients(e.eachClient(func(c confFile) confFile { return c.set(c.iface(), "CertSHA256", pin) }))
	if pin != "" {
		e.notes = append(e.notes, "客户端需要的指纹：CertSHA256 = "+pin)
	}
	e.stage()
}

// changeIPv6 gives everyone in the tunnel an IPv6 address that matches the IPv4
// address, or takes these away.
func (e *editor) changeIPv6() {
	s := e.ask("新的 IPv6 网段（回车不变，- 去掉，random 随机生成）", "", func(s string) error {
		if s == "" || s == "-" || s == "random" {
			return nil
		}
		return checkIPv6Subnet(s)
	})
	if e.err != nil || s == "" {
		return
	}
	subnet, before, after := e.cfg.Addresses[0], e.ipv6(), netip.Prefix{}
	switch s {
	case "-":
	case "random":
		after = randomIPv6()
	default:
		after = netip.MustParsePrefix(s).Masked()
	}
	change := func(list []netip.Prefix, single bool) string {
		var out []string
		added := false
		for _, p := range list {
			if before.IsValid() && before.Contains(p.Addr()) {
				continue
			}
			out = append(out, p.String())
			if after.IsValid() && !added && subnet.Contains(p.Addr()) {
				added = true
				bits := after.Bits()
				if single {
					bits = 128
				}
				out = append(out, netip.PrefixFrom(matching(p.Addr(), subnet, after), bits).String())
			}
		}
		return strings.Join(out, ", ")
	}
	e.noteClients(e.eachClient(func(c confFile) confFile {
		cfg, err := parse(c)
		if err != nil {
			return c
		}
		return c.set(c.iface(), "Address", change(cfg.Addresses, false))
	}))
	for i, p := range e.cfg.Peers { // the number of lines may change
		e.c = e.c.set(e.c.peers()[i], "AllowedIPs", change(p.AllowedIPs, true))
	}
	e.c = e.c.set(e.c.iface(), "Address", change(e.cfg.Addresses, false))
	e.stage()
}

// endpoint returns the URL for clients, and asks for it if no file has it.
func (e *editor) endpoint() string {
	if s := e.c.get(e.c.iface(), clientEndpoint); checkEndpoint(s) == nil {
		return s
	}
	for _, c := range e.clients() {
		if s := c.get(c.peers()[0], "Endpoint"); checkEndpoint(s) == nil {
			return s
		}
	}
	s := e.ask("客户端使用的服务器地址（如 https://vpn.example.com"+e.cfg.Path+"）", "", checkEndpoint)
	if e.err == nil {
		e.c = e.c.set(e.c.iface(), clientEndpoint, s)
	}
	return s
}

// pin returns the certificate hash for a new client's file.
func (e *editor) pin(endpoint string) string {
	for _, c := range e.clients() {
		return c.get(c.iface(), "CertSHA256")
	}
	if e.cfg.Listen == "" {
		return "" // the certificate is the proxy's
	}
	abs := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(e.dir, p)
	}
	u, _ := url.Parse(endpoint)
	pin, err := pinFor(abs(e.cfg.Cert), abs(e.cfg.Key), u.Hostname())
	if err != nil {
		e.err = err
	}
	return pin
}

// The name is also that of the network interface, which Linux limits to 15 bytes.
var clientName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$`)

func (e *editor) addClient() {
	generate := e.choose("新客户端的密钥", "在这里生成，并写出完整的客户端配置", "客户端已有自己的配置，只登记它的公钥") == 0
	exists := func(name string) bool {
		_, err := os.Lstat(filepath.Join(e.dir, name+".conf"))
		return err == nil || slices.ContainsFunc(e.c.peers(), func(h int) bool { return e.c.title(h) == name })
	}
	def := ""
	for i := 1; def == "" || exists(def); i++ {
		def = fmt.Sprintf("client%d", i)
	}
	name := e.ask("名称", def, func(s string) error {
		if !clientName.MatchString(s) {
			return errors.New("只能用字母、数字、- 和 _，最长 15 个字符")
		}
		if exists(s) {
			return errors.New("已经存在")
		}
		return nil
	})
	next := ""
	if a := e.freeAddress(); a.IsValid() {
		next = a.String()
	}
	text := e.ask("隧道地址", next, func(s string) error {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return errors.New("只填地址，不带 /24 之类的后缀")
		}
		if !e.cfg.Addresses[0].Masked().Contains(a) {
			return fmt.Errorf("不在隧道网段 %s 内", e.cfg.Addresses[0].Masked())
		}
		if e.used(a) {
			return errors.New("已被占用")
		}
		return nil
	})
	var priv, pub string
	if generate {
		priv, pub = newKeyPair()
	} else {
		pub = e.ask("客户端的公钥", "", func(s string) error {
			if err := checkKey(s); err != nil {
				return err
			}
			if s == publicKey(e.cfg.PrivateKey) {
				return errors.New("这是服务端自己的公钥")
			}
			if slices.ContainsFunc(e.cfg.Peers, func(p config.Peer) bool { return keyText(p.PublicKey) == s }) {
				return errors.New("已经登记过")
			}
			return nil
		})
	}
	if e.err != nil {
		return
	}
	addr := netip.MustParseAddr(text)
	subnet, v6 := e.cfg.Addresses[0], e.ipv6()
	if !addr.Is4() || v6.IsValid() && e.used(matching(addr, subnet, v6)) {
		v6 = netip.Prefix{}
	}
	iface, single := addresses(addr, subnet, v6)
	if generate {
		endpoint := e.endpoint()
		if e.err != nil {
			return
		}
		pin := e.pin(endpoint)
		if e.err != nil {
			return
		}
		allowed, dns := subnet.Masked().String(), ""
		if e.cfg.NAT && e.choose("它的哪些流量经过隧道", "全部流量（全局代理）", "只有隧道网段") == 0 {
			allowed, dns = everything, e.askDNS()
		}
		if e.err != nil {
			return
		}
		e.files[name+".conf"] = clientConf(priv, iface, e.cfg.Token, pin, dns, publicKey(e.cfg.PrivateKey), "", allowed, endpoint)
		e.notes = append(e.notes, fmt.Sprintf("把 %s 安全地传到那台设备。它含有私钥，只能给一台设备用。", filepath.Join(e.dir, name+".conf")))
	} else {
		e.notes = append(e.notes, fmt.Sprintf("请确认客户端配置中：Address = %s，[Peer] 的 PublicKey = %s", iface, publicKey(e.cfg.PrivateKey)))
	}
	e.c = append(e.c, "", "# "+name, "[Peer]", "PublicKey = "+pub, "AllowedIPs = "+single)
	e.stage()
}

func (e *editor) used(a netip.Addr) bool {
	for _, p := range e.cfg.Addresses {
		if p.Addr() == a {
			return true
		}
	}
	for _, p := range e.cfg.Peers {
		for _, r := range p.AllowedIPs {
			if r.Contains(a) {
				return true
			}
		}
	}
	return false
}

// freeAddress returns the first unused address of the tunnel, if there is one.
func (e *editor) freeAddress() netip.Addr {
	subnet := e.cfg.Addresses[0].Masked()
	a := subnet.Addr().Next()
	for range 1 << 16 {
		next := a.Next()
		if !subnet.Contains(a) || a.Is4() && !subnet.Contains(next) { // the broadcast address
			break
		}
		if !e.used(a) {
			return a
		}
		a = next
	}
	return netip.Addr{}
}

func (e *editor) removeClient() {
	peers := e.c.peers()
	var options []string
	for i, h := range peers {
		name := e.c.title(h)
		if name == "" {
			name = fmt.Sprintf("第 %d 个", i+1)
		}
		options = append(options, fmt.Sprintf("%s  %s  %s", name, e.c.get(h, "AllowedIPs"), e.c.get(h, "PublicKey")))
	}
	n := e.chooseOr(len(peers), "删除哪一个客户端", append(options, "返回")...)
	if e.err != nil || n == len(peers) {
		return
	}
	pub, file := e.c.get(peers[n], "PublicKey"), ""
	for name, c := range e.clients() {
		if cfg, err := parse(c); err == nil && publicKey(cfg.PrivateKey) == pub {
			file = name
		}
	}
	question := "确定删除？它将无法再连接 (y/N)"
	if file != "" {
		question = "确定删除？它将无法再连接，" + file + " 也会一起删除 (y/N)"
	}
	if a := e.ask(question, "n", nil); e.err != nil || !strings.EqualFold(a, "y") && !strings.EqualFold(a, "yes") {
		return
	}
	if file != "" {
		if e.err = os.Remove(filepath.Join(e.dir, file)); e.err != nil {
			return
		}
	}
	e.c = e.c.remove(peers[n])
	e.stage()
}

// publicKey returns the base64 public key of a hex private key.
func publicKey(priv string) string {
	b, err := hex.DecodeString(priv)
	if err != nil {
		return ""
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// keyText returns a hex key in base64.
func keyText(s string) string {
	b, _ := hex.DecodeString(s)
	return base64.StdEncoding.EncodeToString(b)
}
