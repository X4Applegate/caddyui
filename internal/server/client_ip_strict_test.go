// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"path/filepath"
	"testing"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1093: when Caddy reads X-Forwarded-For for the client IP (named in
// Client IP headers, or Caddy's default when none is named), the servers
// get trusted_proxies_strict, so Caddy takes the rightmost address that is
// not a trusted proxy rather than the leftmost, which the client writes.
func TestClientIPSettingsStrictWithXFF(t *testing.T) {
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	cfg := map[string]any{"apps": map[string]any{"http": map[string]any{"servers": map[string]any{
		"srv0":         map[string]any{"listen": []any{":443"}},
		"caddyui_http": map[string]any{"listen": []any{":80"}},
	}}}}
	server := func(name string) map[string]any {
		return cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[name].(map[string]any)
	}
	for _, c := range []struct {
		name, proxies, headers string
		strict                 bool
	}{
		{"X-Forwarded-For named", "10.0.0.0/8", "X-Forwarded-For", true},
		{"no header named (Caddy's default is X-Forwarded-For)", "10.0.0.0/8", "", true},
		{"X-Forwarded-For after CF-Connecting-IP", "173.245.48.0/20", "CF-Connecting-IP, X-Forwarded-For", true},
		{"lower-case name", "10.0.0.0/8", "x-forwarded-for", true},
		// Controls: a header with one address, and no trusted proxies.
		{"CF-Connecting-IP only", "173.245.48.0/20", "CF-Connecting-IP", false},
		{"X-Real-IP only", "10.0.0.0/8", "X-Real-IP", false},
		{"no trusted proxies", "", "X-Forwarded-For", false},
		// Settings changed back: the earlier strict setting is removed.
		{"strict removed again", "173.245.48.0/20", "CF-Connecting-IP", false},
	} {
		if err := models.SetSetting(conn, settingTrustedProxies, c.proxies); err != nil {
			t.Fatal(err)
		}
		if err := models.SetSetting(conn, settingClientIPHeaders, c.headers); err != nil {
			t.Fatal(err)
		}
		if c.name == "strict removed again" {
			for _, n := range []string{"srv0", "caddyui_http"} {
				server(n)["trusted_proxies_strict"] = 1
			}
		}
		applyClientIPSettings(cfg, conn)
		for _, n := range []string{"srv0", "caddyui_http"} {
			v, has := server(n)["trusted_proxies_strict"]
			if c.strict && (!has || v != 1) {
				b, _ := json.Marshal(server(n))
				t.Errorf("%s: %s has no trusted_proxies_strict 1: %s", c.name, n, b)
			}
			if !c.strict && has {
				t.Errorf("%s: %s has trusted_proxies_strict %v", c.name, n, v)
			}
		}
	}
}
