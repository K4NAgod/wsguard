package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/K4NAgod/wsguard/httpbind"
	"github.com/K4NAgod/wsguard/internal/config"
	"github.com/K4NAgod/wsguard/internal/selfcert"
)

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", ".", "directory for the files")
	fs.Parse(args)
	abs, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	w := &wizard{in: bufio.NewReader(os.Stdin), out: os.Stdout, dir: abs, files: map[string]string{}}
	w.search = []string{localPath("."), localPath("~/"), abs}
	return w.run()
}

// wizard asks for what a configuration needs. It writes nothing until all
// questions are answered.
type wizard struct {
	in    *bufio.Reader
	out   io.Writer
	dir   string
	files map[string]string // to write, by name
	notes []string          // to print at the end
	err   error             // ends all questions

	search []string // where to look for files to import
}

func (w *wizard) run() error {
	w.say("回车使用方括号里的默认值，Ctrl-C 随时退出；全部答完才会写入文件。\n")
	role := w.choose("这台机器的角色",
		"服务端：生成服务端配置，以及每个客户端的配置",
		"客户端：导入服务端生成的 clientN.conf，或手动填写")
	if role == 0 {
		w.server()
	} else {
		w.client()
	}
	if w.err != nil {
		return w.err
	}
	return w.save()
}

func (w *wizard) server() {
	mode := w.choose("客户端怎样连到服务器",
		"直连，同时开放 h2（TCP）和 h3（UDP）",
		"直连，只开放 h2（TCP）",
		"直连，只开放 h3（UDP）",
		"h2 经 nginx 等反向代理，h3 直连",
		"只经反向代理或 CDN（h2）")
	const (
		both = iota
		onlyH2
		onlyH3
		proxyAndH3
		onlyProxy
	)
	scheme := []string{"https", "h2", "h3", "https", "h2"}[mode]

	host := w.ask("服务器的域名或公网 IP", "", checkHost)
	port := w.ask("对外端口", "443", checkPort)
	path, token := "/"+strings.ToLower(rand.Text()), rand.Text()

	var conf strings.Builder
	var pin string
	if mode != onlyProxy {
		fmt.Fprintf(&conf, "Listen = :%s\n", port)
		switch mode {
		case onlyH2:
			conf.WriteString("Protocols = h2\n")
		case onlyH3, proxyAndH3:
			conf.WriteString("Protocols = h3\n")
		}
		var cert, key string
		cert, key, pin = w.certificate(host)
		fmt.Fprintf(&conf, "Cert = %s\nKey = %s\n", cert, key)
		if pin != "" && mode == proxyAndH3 {
			w.notes = append(w.notes, "客户端固定了证书指纹，所以反向代理必须使用同一张证书。")
		}
	}
	if mode == proxyAndH3 || mode == onlyProxy {
		local := w.ask("反向代理转发到的本地地址", "127.0.0.1:8080", func(s string) error {
			_, err := netip.ParseAddrPort(s)
			return err
		})
		fmt.Fprintf(&conf, "ProxyListen = %s\n", local)
		w.notes = append(w.notes, fmt.Sprintf(`在 nginx 中监听 TCP %s 的 server 块里加入：
    location = %s {
        proxy_pass http://%s;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }`, port, path, local))
	}

	subnet := netip.MustParsePrefix(w.ask("隧道网段（不要与现有网络重复）", "10.9.0.0/24", checkSubnet)).Masked()
	count, _ := strconv.Atoi(w.ask("客户端数量", "1", func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 250 {
			return errors.New("请输入 1 到 250")
		}
		// The network, server and IPv4 broadcast addresses are taken.
		if bits := subnet.Addr().BitLen() - subnet.Bits(); bits < 9 && n > 1<<bits-3 {
			return fmt.Errorf("%s 放不下这么多客户端", subnet)
		}
		return nil
	}))
	allowed, dns, v6 := subnet.String(), "", netip.Prefix{}
	if w.choose("客户端的哪些流量经过隧道", "只有隧道网段，用于访问服务器和其他客户端", "全部流量（全局代理），经这台服务器上网") == 1 {
		allowed = everything
		dns = w.askDNS()
		conf.WriteString("NAT = yes\n")
		if subnet.Addr().Is4() {
			v6 = w.askIPv6()
		}
	}
	if w.err != nil {
		return
	}

	priv, pub := newKeyPair()
	addr := subnet.Addr().Next()
	own, _ := addresses(addr, subnet, v6)
	endpoint := scheme + "://" + authority(host, port) + path
	// The comment tells the config command what to write for further clients.
	server := fmt.Sprintf("[Interface]\n# ClientEndpoint = %s\nPrivateKey = %s\nAddress = %s\n%sPath = %s\nToken = %s\n",
		endpoint, priv, own, conf.String(), path, token)
	for i := range count {
		cpriv, cpub := newKeyPair()
		addr = addr.Next()
		iface, single := addresses(addr, subnet, v6)
		server += fmt.Sprintf("\n# client%d\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", i+1, cpub, single)
		w.files[fmt.Sprintf("client%d.conf", i+1)] = clientConf(cpriv, iface, token, pin, dns, pub, "", allowed, endpoint)
	}
	w.files["server.conf"] = server

	tcp, udp := "TCP "+port, "UDP "+port
	w.notes = append(w.notes,
		"防火墙需要放行："+[]string{tcp + " 和 " + udp, tcp, udp, tcp + " 和 " + udp, tcp}[mode],
		"每个 clientN.conf 只给一台设备用。它含有私钥，请通过安全的方式传送，之后可从服务器上删除。",
		"在服务器上启动："+w.command("server.conf"))
}

// certificate returns the paths for the configuration, and the hash to pin if
// clients cannot verify the certificate otherwise.
func (w *wizard) certificate(host string) (cert, key, pin string) {
	if w.choose("TLS 证书", "生成自签名证书（客户端会固定它的指纹）", "使用已有的证书文件") == 0 {
		if w.err != nil {
			return "", "", ""
		}
		certPEM, keyPEM, err := selfcert.Generate([]string{host}, 10*365*24*time.Hour)
		if err != nil {
			w.err = err
			return "", "", ""
		}
		w.files["cert.pem"], w.files["key.pem"] = string(certPEM), string(keyPEM)
		block, _ := pem.Decode(certPEM)
		return "cert.pem", "key.pem", selfcert.Pin(block.Bytes)
	}

	abs := func(p string) string { p, _ = filepath.Abs(strings.Trim(p, `"`)); return p }
	cert = abs(w.ask("证书文件（PEM，含完整证书链）", "", func(s string) error { _, err := os.ReadFile(abs(s)); return err }))
	key = abs(w.ask("私钥文件（PEM）", "", func(s string) error { _, err := tls.LoadX509KeyPair(cert, abs(s)); return err }))
	if w.err != nil {
		return "", "", ""
	}
	pin, err := pinFor(cert, key, host)
	if w.err = err; pin != "" {
		w.say("  系统无法验证这张证书，所以客户端会固定它的指纹；以后更换证书时，要同时更新客户端的 CertSHA256。")
	}
	return cert, key, pin
}

// pinFor returns the hash to pin for a certificate, or "" if clients can verify
// it for host with certificate authorities.
func pinFor(cert, key, host string) (string, error) {
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return "", err
	}
	chain := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			chain.AddCert(c)
		}
	}
	if _, err := pair.Leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: chain}); err != nil {
		return selfcert.Pin(pair.Certificate[0]), nil
	}
	return "", nil
}

// everything is the AllowedIPs value for a full tunnel.
const everything = "0.0.0.0/0, ::/0"

func (w *wizard) askDNS() string {
	dns := w.ask("客户端使用的 DNS 服务器（逗号分隔，填 - 表示不改动系统设置）", "1.1.1.1, 8.8.8.8", func(s string) error {
		if s == "-" {
			return nil
		}
		for _, a := range strings.Split(s, ",") {
			if _, err := netip.ParseAddr(strings.TrimSpace(a)); err != nil {
				return err
			}
		}
		return nil
	})
	if dns == "-" {
		return ""
	}
	return dns
}

// askIPv6 returns the zero prefix if the tunnel shall have no IPv6.
func (w *wizard) askIPv6() (p netip.Prefix) {
	def := "-"
	if hasIPv6() {
		def = randomIPv6().String()
	}
	s := w.ask("隧道的 IPv6 网段（客户端经它访问 IPv6 网站，填 - 表示不用）", def, func(s string) error {
		if s == "-" {
			return nil
		}
		return checkIPv6Subnet(s)
	})
	if s != "-" && w.err == nil {
		p = netip.MustParsePrefix(s).Masked()
	}
	return p
}

func checkIPv6Subnet(s string) error {
	if p, err := netip.ParsePrefix(s); err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() > 96 {
		return errors.New("格式应为 fd12:3456:789a::/64，前缀长度最大 96")
	}
	return nil
}

// randomIPv6 returns a private network that is most likely unique (RFC 4193).
func randomIPv6() netip.Prefix {
	a := [16]byte{0xfd}
	rand.Read(a[1:6])
	return netip.PrefixFrom(netip.AddrFrom16(a), 64)
}

// hasIPv6 reports whether this machine has a public IPv6 address.
func hasIPv6() bool {
	addrs, _ := net.InterfaceAddrs()
	public := netip.MustParsePrefix("2000::/3")
	return slices.ContainsFunc(addrs, func(a net.Addr) bool {
		p, err := netip.ParsePrefix(a.String())
		return err == nil && public.Contains(p.Addr())
	})
}

// addresses returns the Address of a machine with address a in subnet, and the
// AllowedIPs for it. With a valid v6 both include its IPv6 address.
func addresses(a netip.Addr, subnet, v6 netip.Prefix) (iface, single string) {
	iface = netip.PrefixFrom(a, subnet.Bits()).String()
	single = netip.PrefixFrom(a, a.BitLen()).String()
	if v6.IsValid() {
		b := matching(a, subnet, v6)
		iface += ", " + netip.PrefixFrom(b, v6.Bits()).String()
		single += ", " + netip.PrefixFrom(b, 128).String()
	}
	return iface, single
}

// matching returns the address in v6 with the same position as a in the IPv4
// network from.
func matching(a netip.Addr, from, v6 netip.Prefix) netip.Addr {
	a4, first, b := a.As4(), from.Masked().Addr().As4(), v6.Masked().Addr().As16()
	binary.BigEndian.PutUint32(b[12:], binary.BigEndian.Uint32(a4[:])-binary.BigEndian.Uint32(first[:]))
	return netip.AddrFrom16(b)
}

// clientConf returns a client's configuration file. token, pin, dns and psk can be
// empty.
func clientConf(priv, addr, token, pin, dns, serverPub, psk, allowed, endpoint string) string {
	s := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\n", priv, addr)
	if token != "" {
		s += "Token = " + token + "\n"
	}
	if pin != "" {
		s += "CertSHA256 = " + pin + "\n"
	}
	if dns != "" {
		s += "DNS = " + dns + "\n"
	}
	s += "\n[Peer]\nPublicKey = " + serverPub + "\n"
	if psk != "" {
		s += "PresharedKey = " + psk + "\n"
	}
	return s + fmt.Sprintf("AllowedIPs = %s\nEndpoint = %s\nPersistentKeepalive = 25\n", allowed, endpoint)
}

// authority returns the host and port part of an https URL.
func authority(host, port string) string {
	if port != "443" {
		return net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func (w *wizard) client() {
	if w.choose("怎样配置这个客户端",
		"导入服务端生成的配置文件（clientN.conf）",
		"手动填写全部信息") == 0 {
		w.importClient()
	} else {
		w.enterClient()
	}
	w.notes = append(w.notes, "启动："+w.command(clientFile))
}

const clientFile = "client.conf"

// importClient copies a file that the server made.
func (w *wizard) importClient() {
	var found []string
	for _, dir := range w.search {
		names, _ := filepath.Glob(filepath.Join(dir, "client*.conf"))
		for _, name := range names {
			if _, err := w.readClient(name); err == nil && !slices.Contains(found, name) {
				found = append(found, name)
			}
		}
	}
	n := len(found)
	if n > 0 {
		n = w.choose("要导入的配置文件", append(slices.Clone(found), "其他文件，输入路径")...)
	}
	var name string
	if n < len(found) {
		name = found[n]
	} else {
		name = localPath(w.ask("配置文件的路径（先把服务端生成的 clientN.conf 传到这台机器）", "", func(s string) error {
			_, err := w.readClient(localPath(s))
			return err
		}))
	}
	if w.err != nil {
		return
	}
	text, err := w.readClient(name)
	if err != nil {
		w.err = err
		return
	}
	w.files[clientFile] = text
	w.notes = append(w.notes, fmt.Sprintf("已导入 %s。它含有私钥，确认能连接后可以删除原文件。", name))
}

// localPath makes a path as typed by the user absolute.
func localPath(s string) string {
	s = strings.Trim(s, `"'`)
	if rest, ok := strings.CutPrefix(s, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			s = filepath.Join(home, rest)
		}
	}
	if abs, err := filepath.Abs(s); err == nil {
		return abs
	}
	return s
}

// readClient returns the text of a client's configuration that can be imported.
func (w *wizard) readClient(name string) (string, error) {
	fi, err := os.Stat(name)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return "", errors.New("不是配置文件")
	}
	if old, err := os.Stat(filepath.Join(w.dir, clientFile)); err == nil && os.SameFile(fi, old) {
		return "", errors.New("这就是正在使用的配置，不需要导入")
	}
	b, err := os.ReadFile(name)
	if err != nil {
		return "", err
	}
	text := strings.ReplaceAll(strings.TrimPrefix(string(b), "\ufeff"), "\r\n", "\n")
	c, err := config.Parse(strings.NewReader(text))
	if err != nil {
		return "", err
	}
	if c.Listen != "" || c.ProxyListen != "" {
		return "", errors.New("这是服务端的配置，请选择 clientN.conf")
	}
	if len(c.Peers) == 0 || c.Peers[0].Endpoint == "" {
		return "", errors.New("配置中没有服务器地址（Endpoint）")
	}
	return text, checkEndpoint(c.Peers[0].Endpoint)
}

func (w *wizard) enterClient() {
	w.say("\n以下各项都可以在服务端生成的 clientN.conf 里找到。")
	endpoint := w.ask("服务器地址 Endpoint（如 https://vpn.example.com/路径，也可用 h3://、h2://、wss://）", "", checkEndpoint)
	token := w.ask("Token（没有则留空）", "", nil)
	pin := w.ask("证书指纹 CertSHA256（服务器用正式证书时留空）", "", optional(func(s string) error {
		_, err := selfcert.PinnedConfig(s)
		return err
	}))
	pub := w.ask("服务端公钥 PublicKey", "", checkKey)
	psk := w.ask("预共享密钥 PresharedKey（没有则留空）", "", optional(checkKey))
	priv := w.ask("本机私钥 PrivateKey（留空则新生成一个，之后要在服务端登记）", "", optional(checkKey))
	addrs := w.ask("本机的隧道地址 Address（逗号分隔）", "10.9.0.2/24", checkPrefixes)
	var nets, singles []string
	for _, s := range strings.Split(addrs, ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			nets = append(nets, p.Masked().String())
			singles = append(singles, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()).String())
		}
	}
	allowed := w.ask("经隧道访问的网段 AllowedIPs（逗号分隔；全局代理填 "+everything+"）", strings.Join(nets, ", "), checkPrefixes)
	dns := ""
	if strings.Contains(allowed, "/0") {
		dns = w.askDNS()
	}
	if w.err != nil {
		return
	}
	var mine string
	if priv == "" {
		priv, mine = newKeyPair()
		w.notes = append(w.notes, fmt.Sprintf("服务端必须登记这台机器，否则握手会失败：在服务器上运行 wsguard config，选“添加客户端”并填写下面的公钥和地址；\n或在服务端配置的末尾加入这几行。之后重启服务端。\n[Peer]\nPublicKey = %s\nAllowedIPs = %s", mine, strings.Join(singles, ", ")))
	} else {
		b, _ := base64.StdEncoding.DecodeString(priv)
		k, err := ecdh.X25519().NewPrivateKey(b)
		if err != nil {
			w.err = err
			return
		}
		mine = base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
		w.notes = append(w.notes, "本机公钥是 "+mine+"，应与服务端登记的一致。")
	}
	w.files[clientFile] = clientConf(priv, addrs, token, pin, dns, pub, psk, allowed, endpoint)
}

// optional accepts an empty answer, and otherwise what check accepts.
func optional(check func(string) error) func(string) error {
	return func(s string) error {
		if s == "" {
			return nil
		}
		return check(s)
	}
}

func checkPrefixes(s string) error {
	for _, p := range strings.Split(s, ",") {
		if _, err := netip.ParsePrefix(strings.TrimSpace(p)); err != nil {
			return err
		}
	}
	return nil
}

func (w *wizard) command(file string) string {
	exe, err := os.Executable()
	if err != nil {
		exe = "wsguard"
	}
	return fmt.Sprintf("（需要管理员或 root 权限）\n    \"%s\" up \"%s\"", exe, filepath.Join(w.dir, file))
}

// save checks and writes w.files.
func (w *wizard) save() error {
	var exist []string
	for name := range w.files {
		if _, err := os.Lstat(filepath.Join(w.dir, name)); err == nil {
			exist = append(exist, name)
		}
	}
	slices.Sort(exist)
	if len(exist) > 0 {
		w.say("\n%s 中已有：%s", w.dir, strings.Join(exist, "、"))
		a := w.ask("覆盖它们？旧的密钥将无法恢复 (y/N)", "n", nil)
		if w.err != nil {
			return w.err
		}
		if !strings.EqualFold(a, "y") && !strings.EqualFold(a, "yes") {
			return errors.New("已取消，没有写入任何文件")
		}
	}
	if err := os.MkdirAll(w.dir, 0o700); err != nil {
		return err
	}
	if err := w.write(); err != nil {
		return err
	}
	for _, n := range w.notes {
		w.say("\n* %s", n)
	}
	return nil
}

// write checks all of w.files, writes them, and empties the map.
func (w *wizard) write() error {
	names := slices.Sorted(maps.Keys(w.files))
	for _, name := range names {
		if strings.HasSuffix(name, ".conf") {
			if _, err := config.Parse(strings.NewReader(w.files[name])); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	for _, name := range names {
		if err := writePrivate(filepath.Join(w.dir, name), w.files[name]); err != nil {
			return err
		}
	}
	clear(w.files)
	w.say("\n已写入 %s：%s", w.dir, strings.Join(names, "、"))
	return nil
}

// writePrivate replaces a file in one step. Only the owner can read it, except on
// Windows, where it gets the permissions of its directory.
func writePrivate(name, text string) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".wsguard-*") // mode 0600
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), name)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

func (w *wizard) say(format string, a ...any) { fmt.Fprintf(w.out, format+"\n", a...) }

// ask repeats a question until check accepts the answer. After an error it
// returns def, which may be invalid, unless def is empty.
func (w *wizard) ask(question, def string, check func(string) error) string {
	for w.err == nil {
		if def != "" {
			fmt.Fprintf(w.out, "%s [%s]: ", question, def)
		} else {
			fmt.Fprintf(w.out, "%s: ", question)
		}
		line, err := w.in.ReadString('\n')
		if line = strings.TrimSpace(line); err != nil && line == "" {
			w.say("")
			w.err = errors.New("输入已结束，没有写入任何文件")
			break
		}
		if line == "" {
			line = def
		}
		switch {
		case strings.Contains(line, "#"):
			err = errors.New("不能包含 #，配置文件用它表示注释")
		case check != nil:
			err = check(line)
		default:
			err = nil
		}
		if err == nil {
			return line
		}
		w.say("  无效：%v", err)
	}
	return def
}

// choose returns the index of the chosen option; the first is the default.
func (w *wizard) choose(question string, options ...string) int {
	return w.chooseOr(0, question, options...)
}

// chooseOr is choose with another default.
func (w *wizard) chooseOr(def int, question string, options ...string) int {
	w.say("\n%s：", question)
	for i, o := range options {
		w.say("  %d) %s", i+1, o)
	}
	n, _ := strconv.Atoi(w.ask("选择", strconv.Itoa(def+1), func(s string) error {
		if n, err := strconv.Atoi(s); err != nil || n < 1 || n > len(options) {
			return fmt.Errorf("请输入 1 到 %d", len(options))
		}
		return nil
	}))
	return n - 1
}

var hostName = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$`)

func checkHost(s string) error {
	if _, err := netip.ParseAddr(s); err != nil && (!hostName.MatchString(s) || len(s) > 253) {
		return errors.New("只填域名或 IP，不带 https:// 和端口")
	}
	return nil
}

func checkPort(s string) error {
	if n, err := strconv.ParseUint(s, 10, 16); err != nil || n == 0 {
		return errors.New("请输入 1 到 65535")
	}
	return nil
}

func checkSubnet(s string) error {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return errors.New("格式应为 10.9.0.0/24")
	}
	if p.Addr().BitLen()-p.Bits() < 2 {
		return errors.New("网段太小")
	}
	return nil
}

func checkEndpoint(s string) error {
	_, err := httpbind.New(httpbind.Options{}).ParseEndpoint(s)
	return err
}

func checkKey(s string) error {
	if b, err := base64.StdEncoding.DecodeString(s); err != nil || len(b) != 32 {
		return errors.New("应为 44 个字符的 base64 密钥")
	}
	return nil
}

// newKeyPair returns WireGuard keys in base64.
func newKeyPair() (priv, pub string) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err) // rand.Reader never fails
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}
