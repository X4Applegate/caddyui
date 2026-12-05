// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// ratelimitCaddy returns a caddy binary on PATH that has the rate_limit
// module (the CaddyUI image's build), or skips.
func ratelimitCaddy(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Skip("no caddy on PATH")
	}
	out, err := exec.Command(bin, "list-modules").Output()
	if err != nil || !strings.Contains(string(out), "http.handlers.rate_limit") {
		t.Skip("the caddy on PATH has no rate_limit module")
	}
	return bin
}

// T-1093, in a real Caddy: the client IP settings CaddyUI writes
// (applyClientIPSettings) make a spoofed X-Forwarded-For worthless behind a
// trusted proxy. 127.0.0.1 is the trusted proxy; each request carries
// "<chosen>, 203.0.113.7", as a proxy appending the address it saw would
// send it. The client IP (echoed by the route) is 203.0.113.7, and the
// per-host rate limit (2 per minute) answers 429 on the third request,
// whatever the client chose. Without strict mode (the settings before
// T-1093, checked too) the client IP was the chosen address and the limit
// never applied. CF-Connecting-IP, read first, is not affected.
func TestClientIPStrictInCaddy(t *testing.T) {
	bin := ratelimitCaddy(t)
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	run := func(t *testing.T, headers string, strict bool) (string, func(cf, xff string) (int, string)) {
		t.Helper()
		if err := models.SetSetting(conn, settingTrustedProxies, "127.0.0.1/32"); err != nil {
			t.Fatal(err)
		}
		if err := models.SetSetting(conn, settingClientIPHeaders, headers); err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listen := ln.Addr().String()
		ln.Close()
		route := caddy.BuildProxyRoute(models.ProxyHost{ID: 9, Domains: "ip.e2e.test", ForwardHost: "127.0.0.1", ForwardPort: 9,
			RateLimitEnabled: true, RateLimitEvents: 2, RateLimitWindowSec: 60}, nil)
		var handle []any
		for _, h := range route["handle"].([]any) {
			if m, ok := h.(map[string]any); ok && m["handler"] == "rate_limit" {
				handle = append(handle, m)
			}
		}
		handle = append(handle, map[string]any{"handler": "static_response", "body": "{http.vars.client_ip}"})
		cfg := map[string]any{
			"admin": map[string]any{"disabled": true},
			"apps": map[string]any{"http": map[string]any{"servers": map[string]any{"srv0": map[string]any{
				"listen":          []any{listen},
				"automatic_https": map[string]any{"disable": true},
				"routes":          []any{map[string]any{"match": route["match"], "handle": handle, "terminal": true}},
			}}}},
		}
		applyClientIPSettings(cfg, conn)
		srv := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["srv0"].(map[string]any)
		if !strict {
			delete(srv, "trusted_proxies_strict") // as before T-1093
		}
		b, _ := json.Marshal(cfg)
		dir := t.TempDir()
		fn := filepath.Join(dir, "c.json")
		if err := os.WriteFile(fn, b, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "run", "--config", fn)
		cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
		logf, _ := os.Create(filepath.Join(dir, "caddy.log"))
		cmd.Stdout, cmd.Stderr = logf, logf
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); logf.Close() }) // by its own PID
		deadline := time.Now().Add(10 * time.Second)
		for {
			c, err := net.DialTimeout("tcp", listen, 200*time.Millisecond)
			if err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				out, _ := os.ReadFile(logf.Name())
				t.Fatalf("caddy did not start:\n%s", out)
			}
			time.Sleep(50 * time.Millisecond)
		}
		get := func(cf, xff string) (int, string) {
			req, _ := http.NewRequest(http.MethodGet, "http://"+listen+"/", nil)
			req.Host = "ip.e2e.test"
			if cf != "" {
				req.Header.Set("CF-Connecting-IP", cf)
			}
			if xff != "" {
				req.Header.Set("X-Forwarded-For", xff)
			}
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			return res.StatusCode, strings.TrimSpace(string(body))
		}
		return string(b), get
	}

	t.Run("X-Forwarded-For, strict (CaddyUI now)", func(t *testing.T) {
		cfg, get := run(t, "X-Forwarded-For", true)
		if !strings.Contains(cfg, `"trusted_proxies_strict":1`) {
			t.Fatalf("CaddyUI's settings have no trusted_proxies_strict: %s", cfg)
		}
		var codes []int
		for _, spoof := range []string{"6.6.6.1", "6.6.6.2", "6.6.6.3"} {
			code, ip := get("", spoof+", 203.0.113.7")
			codes = append(codes, code)
			if code == http.StatusOK && ip != "203.0.113.7" {
				t.Errorf("spoofed %s: client IP %q, want 203.0.113.7", spoof, ip)
			}
		}
		if codes[2] != http.StatusTooManyRequests {
			t.Errorf("rotating the spoofed address: statuses %v, want a 429 on the third", codes)
		}
	})
	t.Run("X-Forwarded-For, not strict (before T-1093)", func(t *testing.T) {
		_, get := run(t, "X-Forwarded-For", false)
		var codes []int
		for _, spoof := range []string{"6.6.6.1", "6.6.6.2", "6.6.6.3"} {
			code, ip := get("", spoof+", 203.0.113.7")
			codes = append(codes, code)
			if ip != spoof {
				t.Logf("spoofed %s: client IP %q", spoof, ip)
			}
		}
		t.Logf("before T-1093, statuses %v (the limit never applied)", codes)
		if codes[2] != http.StatusOK {
			t.Errorf("precondition: the old settings already resisted the spoof: %v", codes)
		}
	})
	t.Run("CF-Connecting-IP first, then X-Forwarded-For", func(t *testing.T) {
		cfg, get := run(t, "CF-Connecting-IP, X-Forwarded-For", true)
		if !strings.Contains(cfg, `"trusted_proxies_strict":1`) {
			t.Fatalf("no trusted_proxies_strict: %s", cfg)
		}
		if _, ip := get("198.51.100.4", "6.6.6.6, 203.0.113.7"); ip != "198.51.100.4" {
			t.Errorf("with CF-Connecting-IP: client IP %q, want 198.51.100.4 (unchanged)", ip)
		}
		if _, ip := get("", "6.6.6.6, 203.0.113.8"); ip != "203.0.113.8" {
			t.Errorf("without CF-Connecting-IP: client IP %q, want 203.0.113.8", ip)
		}
	})
	t.Run("CF-Connecting-IP only (control: not strict, unchanged)", func(t *testing.T) {
		cfg, get := run(t, "CF-Connecting-IP", true)
		if strings.Contains(cfg, "trusted_proxies_strict") {
			t.Errorf("strict set without X-Forwarded-For: %s", cfg)
		}
		if _, ip := get("198.51.100.4", "6.6.6.6, 203.0.113.7"); ip != "198.51.100.4" {
			t.Errorf("client IP %q, want 198.51.100.4", ip)
		}
	})
}
