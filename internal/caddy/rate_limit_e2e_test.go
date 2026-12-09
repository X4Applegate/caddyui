// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1088: the per-host rate limit gives every client IP its own bucket, in
// a real Caddy (the CaddyUI image's build, which has caddy-ratelimit;
// skipped without it). With max_events 2, each of three client IPs gets
// two requests through and a 429 on the third. Under the old key,
// {http.request.client_ip}, the key expanded to "" and the second client's
// first request already got a 429.
//
// The client IPs are simulated both ways Caddy works one out: by the
// connection's source address (127.0.0.2-4, not trusted proxies) and by
// X-Forwarded-For from a trusted proxy (127.0.0.1 is the server's only
// trusted proxy).
func TestRateLimitPerClientIPInCaddy(t *testing.T) {
	bin := imageCaddy(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "upstream ok\n")
	}))
	t.Cleanup(upstream.Close)
	upHost, upPortStr, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	upPort, _ := strconv.Atoi(upPortStr)

	const host = "rl.e2e.test"
	p := models.ProxyHost{ID: 41, Domains: host, ForwardScheme: "http", ForwardHost: upHost, ForwardPort: upPort, Enabled: true,
		RateLimitEnabled: true, RateLimitEvents: 2, RateLimitWindowSec: 60}
	route := BuildProxyRoute(p, nil)

	listen, admin := rateLimitE2EListenAndAdmin(t)
	cfg := map[string]any{
		"admin": map[string]any{"listen": admin, "config": map[string]any{"persist": false}},
		"apps": map[string]any{"http": map[string]any{"servers": map[string]any{"rl": map[string]any{
			"listen":          []any{listen},
			"automatic_https": map[string]any{"disable": true},
			"trusted_proxies": map[string]any{"source": "static", "ranges": []any{"127.0.0.1/32"}},
			"routes":          []any{route},
		}}}},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	fn := filepath.Join(dir, "rl.json")
	if err := os.WriteFile(fn, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "--config", fn)
	cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
	logf, err := os.Create(filepath.Join(dir, "caddy.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Stopped by its own PID only.
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		logf.Close()
	})
	caddyLog := func() string { out, _ := os.ReadFile(logf.Name()); return string(out) }

	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", listen, 200*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("caddy did not start listening on %s:\n%s", listen, caddyLog())
		}
		time.Sleep(50 * time.Millisecond)
	}

	get := func(t *testing.T, client *http.Client, xff string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, "http://"+listen+"/", nil)
		req.Host = host
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("request: %v\n%s", err, caddyLog())
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return res.StatusCode
	}
	// Each client: two requests within max_events, then all three clients
	// once more, which goes over.
	check := func(t *testing.T, clients []string, do func(t *testing.T, client string) int) {
		t.Helper()
		for _, c := range clients {
			for i := 1; i <= 2; i++ {
				if got := do(t, c); got != http.StatusOK {
					t.Fatalf("client %s request %d: status %d, want 200 (each client IP has its own bucket of 2)", c, i, got)
				}
			}
		}
		for _, c := range clients {
			if got := do(t, c); got != http.StatusTooManyRequests {
				t.Fatalf("client %s request 3: status %d, want 429", c, got)
			}
		}
	}

	t.Run("source address", func(t *testing.T) {
		clients := []string{"127.0.0.2", "127.0.0.3", "127.0.0.4"}
		byIP := map[string]*http.Client{}
		for _, ip := range clients {
			d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}, Timeout: 2 * time.Second}
			if c, err := d.Dial("tcp", listen); err != nil {
				t.Skipf("cannot connect from %s on this system: %v", ip, err)
			} else {
				c.Close()
			}
			byIP[ip] = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return d.DialContext(ctx, network, addr)
				},
			}}
		}
		check(t, clients, func(t *testing.T, ip string) int { return get(t, byIP[ip], "") })
	})

	t.Run("X-Forwarded-For from a trusted proxy", func(t *testing.T) {
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		check(t, []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}, func(t *testing.T, ip string) int { return get(t, client, ip) })
	})
}

// rateLimitE2EFreePorts returns n distinct free 127.0.0.1 ports (never one
// of the live Caddy's or CaddyUI's well-known ones, never below 10000).
// Every listener stays open until all n ports are picked, so the kernel
// cannot hand the same port out twice; picking them one call at a time
// let the admin and e2e listeners collide (T-1234, CI run 48184138163).
func rateLimitE2EFreePorts(t *testing.T, n int) []string {
	t.Helper()
	var held []net.Listener
	defer func() {
		for _, l := range held {
			l.Close()
		}
	}()
	seen := map[int]bool{}
	var out []string
	for tries := 0; len(out) < n; tries++ {
		if tries >= 20*n {
			t.Fatal("no free high port")
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, l)
		port := l.Addr().(*net.TCPAddr).Port
		switch port {
		case 80, 443, 2019, 8081, 9019:
			continue
		}
		if port < 10000 || seen[port] {
			continue
		}
		seen[port] = true
		out = append(out, fmt.Sprintf("127.0.0.1:%d", port))
	}
	return out
}

// rateLimitE2EListenAndAdmin returns two distinct free ports: one for the
// e2e HTTP server and one for Caddy's admin endpoint.
func rateLimitE2EListenAndAdmin(t *testing.T) (listen, admin string) {
	t.Helper()
	ports := rateLimitE2EFreePorts(t, 2)
	if ports[0] == ports[1] {
		t.Fatalf("admin and e2e listener got the same port %s", ports[0])
	}
	return ports[0], ports[1]
}
