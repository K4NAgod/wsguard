// Command wsguard runs a WireGuard interface whose packets travel over
// WebTransport (HTTP/3) or WebSocket (HTTP/2).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/K4NAgod/wsguard/httpbind"
	"github.com/K4NAgod/wsguard/internal/config"
	"github.com/K4NAgod/wsguard/internal/flow"
	"github.com/K4NAgod/wsguard/internal/selfcert"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const usage = `usage:
  wsguard init [-dir <directory>]    ask questions and write the configuration files
  wsguard config [-dir <directory>] [<config file>]
                                     change a configuration interactively
  wsguard up [-v] [-log <file>] <config file>
                                     run a tunnel until interrupted (needs administrator or root)
  wsguard gencert <host or IP>...    write a self-signed cert.pem and key.pem, and print the pin
  wsguard version                    print the source revision
`

// version is the source revision, set by the install scripts.
var version = "unknown"

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "config":
		err = cmdConfig(os.Args[2:])
	case "version":
		fmt.Println(version)
	case "up":
		err = cmdUp(os.Args[2:])
	case "gencert":
		err = cmdGencert(os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func cmdGencert(hosts []string) error {
	if len(hosts) == 0 {
		return errors.New("gencert needs at least one host name or IP")
	}
	certPEM, keyPEM, err := selfcert.Generate(hosts, 10*365*24*time.Hour)
	if err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		data []byte
		perm os.FileMode
	}{{"key.pem", keyPEM, 0o600}, {"cert.pem", certPEM, 0o644}} {
		w, err := os.OpenFile(f.name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.perm)
		if err != nil {
			return err
		}
		_, err = w.Write(f.data)
		if err := errors.Join(err, w.Close()); err != nil {
			return err
		}
	}
	block, _ := pem.Decode(certPEM)
	fmt.Printf("wrote cert.pem and key.pem; clients need this in [Interface]:\nCertSHA256 = %s\n", selfcert.Pin(block.Bytes))
	return nil
}

func cmdUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	verbose := fs.Bool("v", false, "log WireGuard internals")
	logName := fs.String("log", "", "append the log to this file, and keep it small")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("up needs exactly one configuration file")
	}
	if *logName != "" {
		l, err := openLog(*logName, 4<<20)
		if err != nil {
			return err
		}
		log.SetOutput(l)
	}
	return runService(func(ctx context.Context, started func()) error {
		return up(ctx, fs.Arg(0), *verbose, started)
	})
}

// up runs the tunnel of a configuration file until ctx is done. It calls started
// once the tunnel is up.
func up(ctx context.Context, file string, verbose bool, started func()) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	cfg, err := config.Parse(f)
	f.Close()
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if cfg.MTU == 0 {
		cfg.MTU = httpbind.MTU
	} else if cfg.MTU > httpbind.MaxMTU {
		log.Printf("warning: MTU %d exceeds %d; full packets will be dropped on HTTP/3", cfg.MTU, httpbind.MaxMTU)
	} else if cfg.MTU < httpbind.MTU {
		log.Printf("warning: MTU %d is below %d; some games lose their larger packets", cfg.MTU, httpbind.MTU)
	}
	// Relative certificate paths are relative to the configuration file.
	for _, p := range []*string{&cfg.Cert, &cfg.Key} {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(filepath.Dir(file), *p)
		}
	}

	name := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	dev, err := tun.CreateTUN(name, cfg.MTU)
	if err != nil {
		return fmt.Errorf("create interface %s: %w (this needs administrator or root rights, and wintun.dll on Windows)", name, err)
	}
	if real, err := dev.Name(); err == nil {
		name = real
	}

	logger := &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   func(format string, args ...any) { log.Printf("ERROR: "+format, args...) },
	}
	if verbose {
		logger.Verbosef = log.Printf
	}
	var opts httpbind.Options
	out := outsideTunnel(dev)
	direct, around := selectRoutes(cfg, resolveEndpoints(ctx, cfg, out.resolve))
	if len(around) > 0 {
		opts.Resolve, opts.DialTCP, opts.ListenUDP = out.resolve, out.dialTCP, out.listenUDP
		all4, all6 := netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)
		if slices.Contains(around, all4) && !slices.Contains(around, all6) {
			log.Print("warning: IPv6 does not use the tunnel; add ::/0 to AllowedIPs to change that")
		}
	}
	if cfg.NAT {
		nat, err := withNAT(dev, cfg)
		if err != nil {
			dev.Close()
			return err
		}
		dev = nat
	}
	undo := func() {}
	defer func() { undo() }()
	return run(ctx, cfg, opts, dev, logger, func() (err error) {
		if undo, err = configureInterface(name, cfg, direct, around); err != nil {
			return err
		}
		started()
		return nil
	})
}

// run brings a tunnel up on dev, calls ready, and serves until ctx is done. It
// closes dev.
func run(ctx context.Context, cfg *config.Config, opts httpbind.Options, dev tun.Device, logger *device.Logger, ready func() error) error {
	opts.Token, opts.Logf = cfg.Token, log.Printf
	opts.Connections, opts.TryPaths = cfg.Connections, cfg.TryPaths
	if cfg.CertSHA256 != "" {
		var err error
		if opts.TLSConfig, err = selfcert.PinnedConfig(cfg.CertSHA256); err != nil {
			dev.Close()
			return err
		}
	}
	var wg *device.Device
	opts.Connected = func(endpoint string, moved bool) { greet(wg, cfg, endpoint, !moved) }
	bind := httpbind.New(opts)
	wg = device.NewDevice(flow.Mark(dev), bind, logger)
	defer wg.Close()
	if err := wg.IpcSet(cfg.UAPI()); err != nil {
		return err
	}

	if (cfg.Listen != "" || cfg.ProxyListen != "") && cfg.Token == "" {
		log.Print("warning: no Token set; anyone can hold connections open to this server")
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != cfg.Path {
			http.NotFound(w, r)
			return
		}
		bind.ServeHTTP(w, r)
	})
	serveErr := make(chan error, 2)
	if cfg.ProxyListen != "" {
		ln, err := net.Listen("tcp", cfg.ProxyListen)
		if err != nil {
			return err
		}
		defer ln.Close()
		go func() { serveErr <- httpbind.ServeProxied(ctx, ln, handler) }()
		log.Printf("listening on %s for a reverse proxy (cleartext HTTP)", ln.Addr())
	}
	if cfg.Listen != "" {
		cert, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
		if err != nil {
			return err
		}
		var ln net.Listener
		var pc net.PacketConn
		addr := cfg.Listen
		if cfg.H2 {
			if ln, err = net.Listen("tcp", addr); err != nil {
				return err
			}
			defer ln.Close()
			addr = ln.Addr().String() // the same port for both, if it was 0
			log.Printf("listening on %s/tcp (h2)", addr)
		}
		if cfg.H3 {
			if pc, err = net.ListenPacket("udp", addr); err != nil {
				return err
			}
			defer pc.Close()
			log.Printf("listening on %s/udp (h3)", pc.LocalAddr())
		}
		if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			log.Printf("certificate valid until %s", leaf.NotAfter.Format(time.DateOnly))
		}
		sctx, stop := context.WithCancel(ctx)
		served := make(chan struct{})
		go func() {
			defer close(served)
			serveErr <- httpbind.Serve(sctx, ln, pc, &tls.Config{Certificates: []tls.Certificate{cert}}, handler)
		}()
		// Before the sockets close, tell h3 clients that we are leaving. They would
		// only notice by a timeout otherwise.
		defer func() {
			stop()
			select {
			case <-served:
			case <-time.After(2 * time.Second):
			}
		}()
	}

	if err := wg.Up(); err != nil {
		return err
	}
	if name, err := dev.Name(); err == nil {
		defer serveUAPI(name, wg, logger)()
	}
	if err := ready(); err != nil {
		return err
	}
	log.Print("tunnel is up; press Ctrl-C to stop")
	// Connect even if there is nothing to send yet, so that the server can reach us.
	for _, p := range cfg.Peers {
		if p.Endpoint != "" {
			greet(wg, cfg, p.Endpoint, false)
		}
	}
	select {
	case <-ctx.Done():
		return nil
	case <-wg.Wait():
		return errors.New("the network interface was closed")
	case err := <-serveErr:
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
}

// greet sends a WireGuard message to the peers at endpoint, so that they learn how
// to reach us: a keepalive, or a handshake if there is no session. With renew there
// is always a handshake. Expiring the session first matters, since WireGuard would
// otherwise skip a handshake within 5 seconds of the last one.
func greet(wg *device.Device, cfg *config.Config, endpoint string, renew bool) {
	for _, p := range cfg.Peers {
		var pk device.NoisePublicKey
		if p.Endpoint != endpoint || pk.FromHex(p.PublicKey) != nil {
			continue
		}
		if peer := wg.LookupPeer(pk); peer != nil {
			if renew {
				peer.ExpireCurrentKeypairs()
			}
			peer.SendKeepalive()
		}
	}
}

// resolveEndpoints returns the addresses of all peers' servers.
func resolveEndpoints(ctx context.Context, cfg *config.Config, resolve func(context.Context, string) ([]netip.Addr, error)) (out []netip.Addr) {
	for _, p := range cfg.Peers {
		if p.Endpoint == "" {
			continue
		}
		u, err := url.Parse(p.Endpoint)
		if err != nil {
			continue // IpcSet reports it
		}
		addrs, err := resolve(ctx, u.Hostname())
		if err != nil {
			log.Printf("warning: resolve %s: %v", u.Hostname(), err)
		}
		out = append(out, addrs...)
	}
	return out
}

// selectRoutes returns the AllowedIPs to route into the tunnel. around has those
// that the tunnel's own packets must get around: they contain a server, or all
// addresses.
func selectRoutes(cfg *config.Config, endpoints []netip.Addr) (direct, around []netip.Prefix) {
	for _, p := range cfg.Peers {
	next:
		for _, r := range p.AllowedIPs {
			r = r.Masked()
			for _, a := range cfg.Addresses {
				if a.Masked() == r {
					continue next // the interface address already provides it
				}
			}
			if r.Bits() == 0 || slices.ContainsFunc(endpoints, func(e netip.Addr) bool { return r.Contains(e.Unmap()) }) {
				around = append(around, r)
			} else {
				direct = append(direct, r)
			}
		}
	}
	return direct, around
}
