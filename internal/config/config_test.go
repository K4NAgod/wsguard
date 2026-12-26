package config

import (
	"strings"
	"testing"
)

const k = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

func TestParse(t *testing.T) {
	c, err := Parse(strings.NewReader(`
[Interface]
PrivateKey = ` + k + `  # comment
Address = 10.0.0.1/24, fd00::1
Listen = :443
Cert = c.pem
Key = k.pem
Path = /tunnel
DNS = 1.1.1.1, ::1
NAT = yes
DirectUDPPorts = 53, 5000-5010
Connections = 2
TryPaths = 9

[Peer]
PublicKey = ` + k + `
AllowedIPs = 10.0.0.2/32
AllowedIPs = 10.1.0.0/16
Endpoint = https://example.com/tunnel?a=b
PersistentKeepalive = 25
`))
	if err != nil {
		t.Fatal(err)
	}
	hexKey := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	want := "private_key=" + hexKey + "\nreplace_peers=true\npublic_key=" + hexKey +
		"\nreplace_allowed_ips=true\nallowed_ip=10.0.0.2/32\nallowed_ip=10.1.0.0/16\n" +
		"endpoint=https://example.com/tunnel?a=b\npersistent_keepalive_interval=25\n"
	if got := c.UAPI(); got != want {
		t.Errorf("UAPI:\n%s\nwant:\n%s", got, want)
	}
	if c.Listen != ":443" || c.Path != "/tunnel" || len(c.Addresses) != 2 || len(c.DNS) != 2 || len(c.DirectUDPPorts) != 2 || c.DirectUDPPorts[1].String() != "5000-5010" || !c.NAT || c.Connections != 2 || c.TryPaths != 9 || c.Addresses[1].Bits() != 128 {
		t.Errorf("parsed %+v", c)
	}
}

func TestParseErrors(t *testing.T) {
	base := "[Interface]\nPrivateKey=" + k + "\nAddress=10.0.0.1/24\n"
	for in, want := range map[string]string{
		"":                              "PrivateKey is required",
		"[Interface]\nPrivateKey=short": "line 2",
		base + "Listen=:443":            "Cert and Key",
		base + "Protocols=h2,h1":        "h2, h3",
		base + "Connections=9":          "from 1 to 8",
		base + "TryPaths=8":             "from 9 to 32",
		base + "TryPaths=33":            "from 9 to 32",
		base + "Bogus=1":                "unknown key",
		base + "[Peer]\nAllowedIPs=x":   "line 5",
		base + "[Peer]":                 "PublicKey is required",
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", in, err, want)
		}
	}
}
