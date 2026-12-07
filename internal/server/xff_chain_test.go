package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1136: CaddyUI picks the client IP the way Caddy's strict mode does —
// walk X-Forwarded-For right to left, skip trusted proxies, take the first
// untrusted address; only when the TCP peer itself is trusted.
func TestResolvedClientIPTrustedChain(t *testing.T) {
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	s := &Server{DB: conn}

	cases := []struct {
		name    string
		trusted string // "" = default (loopback/private/link-local)
		peer    string
		xff     []string
		want    string
		viaProx bool
	}{
		{"single trusted proxy", "10.8.0.0/24", "10.8.0.5:1", []string{"198.51.100.9"}, "198.51.100.9", true},
		{"two trusted proxies in a row", "10.8.0.0/24, 172.16.5.5", "10.8.0.5:1", []string{"198.51.100.9, 172.16.5.5"}, "198.51.100.9", true},
		{"three trusted, mixed list form", "10.8.0.0/24\n172.16.5.5\n192.0.2.0/28", "10.8.0.5:1", []string{"198.51.100.9, 192.0.2.3, 172.16.5.5"}, "198.51.100.9", true},
		{"spoofed leftmost entries ignored", "10.8.0.0/24, 172.16.5.5", "10.8.0.5:1", []string{"127.0.0.1, 1.2.3.4, 198.51.100.9, 172.16.5.5"}, "198.51.100.9", true},
		{"spoofed trusted-looking leftmost not reached", "10.8.0.0/24", "10.8.0.5:1", []string{"10.8.0.9, 198.51.100.9"}, "198.51.100.9", true},
		{"untrusted peer: header ignored", "10.8.0.0/24", "203.0.113.7:1", []string{"198.51.100.9, 10.8.0.6"}, "203.0.113.7", false},
		{"every entry trusted: fall back to peer", "10.8.0.0/24", "10.8.0.5:1", []string{"10.8.0.6, 10.8.0.7"}, "10.8.0.5", false},
		{"garbage entries skipped", "10.8.0.0/24", "10.8.0.5:1", []string{"198.51.100.9, unknown, , 10.8.0.6"}, "198.51.100.9", true},
		{"port and ipv6 forms", "10.8.0.0/24", "10.8.0.5:1", []string{"[2001:db8::1]:443, 198.51.100.9:8080"}, "198.51.100.9", true},
		{"ipv6 bracketed entry", "10.8.0.0/24", "10.8.0.5:1", []string{"[2001:db8::1]:443, 10.8.0.6"}, "2001:db8::1", true},
		{"multiple header lines joined", "10.8.0.0/24", "10.8.0.5:1", []string{"1.2.3.4, 198.51.100.9", "10.8.0.6"}, "198.51.100.9", true},
		{"default trust skips private hops", "", "127.0.0.1:1", []string{"6.6.6.6, 198.51.100.9, 192.168.1.2"}, "198.51.100.9", true},
		{"no header", "10.8.0.0/24", "10.8.0.5:1", nil, "10.8.0.5", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := models.SetSetting(conn, settingTrustedProxies, tc.trusted); err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, "/login", nil)
			r.RemoteAddr = tc.peer
			for _, v := range tc.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			got, via := s.resolvedClientIP(r)
			if got != tc.want || via != tc.viaProx {
				t.Fatalf("got (%q,%v), want (%q,%v)", got, via, tc.want, tc.viaProx)
			}
		})
	}
}
