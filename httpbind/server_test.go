package httpbind

import (
	"net/http"
	"testing"
)

func TestLogAddr(t *testing.T) {
	for remote, want := range map[string]string{
		"[2001:db8::1]:0":     "2001:db8::1", // from X-Forwarded-For
		"203.0.113.9:0":       "203.0.113.9",
		"[2001:db8::1]:51820": "[2001:db8::1]:51820",
		"203.0.113.9:443":     "203.0.113.9:443",
		"@":                   "@",
	} {
		if got := logAddr(&http.Request{RemoteAddr: remote}); got != want {
			t.Errorf("logAddr(%q) = %q, want %q", remote, got, want)
		}
	}
}
