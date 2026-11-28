// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-0975: BuildProxyRoute wrote keep_alive.max_conns_per_host,
// keep_alive.probes and keep_alive.maximum_connection_lifetime. None of them
// exists in Caddy's http transport, so Caddy refused the whole server config
// and one such host blocked every sync on that server.

var keepAliveFieldCases = []struct {
	name string
	set  func(*models.ProxyHost)
}{
	{"max conns per host", func(p *models.ProxyHost) { p.MaxConnsPerHost = 64 }},
	{"keep-alive probes", func(p *models.ProxyHost) { p.UpstreamKeepaliveProbes = 5 }},
	{"keep-alive max lifetime", func(p *models.ProxyHost) { p.UpstreamKeepaliveMaxLifetimeSec = 300 }},
	{"all three with keep-alive conns", func(p *models.ProxyHost) {
		p.KeepaliveConns = 16
		p.MaxConnsPerHost = 64
		p.UpstreamKeepaliveProbes = 5
		p.UpstreamKeepaliveMaxLifetimeSec = 300
		p.UpstreamMaxIdleConns = 100
		p.UpstreamKeepAliveProbeIntervalSec = 30
	}},
}

func keepAliveRouteHost(scheme string, set func(*models.ProxyHost)) models.ProxyHost {
	p := models.ProxyHost{ID: 1, Domains: "ka.example.test", ForwardScheme: scheme, ForwardHost: "127.0.0.1", ForwardPort: 8080, Enabled: true}
	set(&p)
	return p
}

func routeTransport(t *testing.T, route map[string]any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(route)
	var r struct {
		Handle []map[string]any `json:"handle"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	for _, h := range r.Handle {
		if h["handler"] == "reverse_proxy" {
			tr, _ := h["transport"].(map[string]any)
			return tr
		}
	}
	t.Fatalf("no reverse_proxy handler in %s", b)
	return nil
}

func TestKeepAliveWritesOnlyCaddyFields(t *testing.T) {
	allowed := map[string]bool{"enabled": true, "probe_interval": true, "max_idle_conns": true, "max_idle_conns_per_host": true, "idle_timeout": true}
	for _, scheme := range []string{"http", "https"} {
		for _, tc := range keepAliveFieldCases {
			t.Run(scheme+"/"+tc.name, func(t *testing.T) {
				p := keepAliveRouteHost(scheme, tc.set)
				tr := routeTransport(t, BuildProxyRoute(p, nil))
				if ka, ok := tr["keep_alive"].(map[string]any); ok {
					for k := range ka {
						if !allowed[k] {
							t.Errorf("keep_alive.%s is not a Caddy field: %v", k, ka)
						}
					}
				}
				if p.MaxConnsPerHost > 0 {
					if got, _ := tr["max_conns_per_host"].(float64); int(got) != p.MaxConnsPerHost {
						t.Errorf("transport.max_conns_per_host = %v, want %d (transport: %v)", tr["max_conns_per_host"], p.MaxConnsPerHost, tr)
					}
				}
			})
		}
	}
}

// Real-Caddy check: the route must pass `caddy validate`. Skipped without a
// caddy binary on PATH.
func TestKeepAliveRouteValidatesInCaddy(t *testing.T) {
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Skip("SKIPPED: no `caddy` binary on PATH, so `caddy validate` did not run — put caddy on PATH to run it")
	}
	dir := t.TempDir()
	for _, scheme := range []string{"http", "https"} {
		for i, tc := range keepAliveFieldCases {
			t.Run(scheme+"/"+tc.name, func(t *testing.T) {
				route := BuildProxyRoute(keepAliveRouteHost(scheme, tc.set), nil)
				cfg := map[string]any{"apps": map[string]any{"http": map[string]any{"servers": map[string]any{
					"s": map[string]any{"listen": []any{":18099"}, "routes": []any{route}}}}}}
				b, _ := json.Marshal(cfg)
				fn := filepath.Join(dir, scheme+string(rune('a'+i))+".json")
				if err := os.WriteFile(fn, b, 0o644); err != nil {
					t.Fatal(err)
				}
				if out, err := exec.Command(bin, "validate", "--config", fn).CombinedOutput(); err != nil {
					t.Fatalf("caddy validate failed: %v\n%s\nconfig: %s", err, out, b)
				}
			})
		}
	}
}
