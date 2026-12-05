// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"encoding/json"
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

// stockCaddy returns a caddy binary for e2e tests that need only standard
// modules: $CADDY_BIN, else `caddy` on PATH; skipped without one.
func stockCaddy(t *testing.T) string {
	t.Helper()
	if b := os.Getenv("CADDY_BIN"); b != "" {
		return b
	}
	b, err := exec.LookPath("caddy")
	if err != nil {
		t.Skip("SKIPPED: no caddy binary (set CADDY_BIN or put caddy on PATH)")
	}
	return b
}

// runScratchCaddy starts bin with routes on a free 127.0.0.1 port and
// returns the listen address. The process is killed by its own PID.
func runScratchCaddy(t *testing.T, bin string, routes []any) (listen string, logOf func() string) {
	t.Helper()
	listen = rateLimitE2EFreePort(t)
	admin := rateLimitE2EFreePort(t)
	cfg := map[string]any{
		"admin": map[string]any{"listen": admin, "config": map[string]any{"persist": false}},
		"apps": map[string]any{"http": map[string]any{"servers": map[string]any{"e2e": map[string]any{
			"listen":          []any{listen},
			"automatic_https": map[string]any{"disable": true},
			"routes":          routes,
		}}}},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	fn := filepath.Join(dir, "cfg.json")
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
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		logf.Close()
	})
	logOf = func() string { out, _ := os.ReadFile(logf.Name()); return string(out) }
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", listen, 200*time.Millisecond)
		if err == nil {
			c.Close()
			return listen, logOf
		}
		if time.Now().After(deadline) {
			t.Fatalf("caddy did not start on %s:\n%s", listen, logOf())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func scratchGet(t *testing.T, listen, host, uri string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://"+listen+uri, nil)
	req.Host = host
	c := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", uri, err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res
}

// T-1090 item 1: X-Request-Hostname reaches the upstream as the request's
// host, not the literal "{http.request.hostname}".
func TestAddXRequestHostnameInCaddy(t *testing.T) {
	bin := stockCaddy(t)
	got := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get("X-Request-Hostname")
	}))
	t.Cleanup(upstream.Close)
	upHost, upPortStr, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	upPort, _ := strconv.Atoi(upPortStr)

	const host = "hn.e2e.test"
	p := models.ProxyHost{ID: 1, Domains: host, ForwardScheme: "http", ForwardHost: upHost, ForwardPort: upPort,
		Enabled: true, AddXRequestHostname: true}
	listen, logOf := runScratchCaddy(t, bin, []any{BuildProxyRoute(p, nil)})
	if res := scratchGet(t, listen, host, "/"); res.StatusCode != 200 {
		t.Fatalf("status %d:\n%s", res.StatusCode, logOf())
	}
	if v := <-got; v != host {
		t.Fatalf("X-Request-Hostname = %q, want %q", v, host)
	}
}

// T-1090 item 3: trailing-slash "remove" redirects /a/b/ to /a/b.
func TestTrailingSlashRemoveInCaddy(t *testing.T) {
	bin := stockCaddy(t)
	const host = "ts.e2e.test"
	p := models.ProxyHost{ID: 2, Domains: host, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 9,
		Enabled: true, TrailingSlashRedirect: "remove"}
	listen, logOf := runScratchCaddy(t, bin, []any{BuildProxyRoute(p, nil)})
	for uri, want := range map[string]string{"/a/": "/a", "/a/b/": "/a/b", "/a/?x=1&y=2": "/a?x=1&y=2"} {
		res := scratchGet(t, listen, host, uri)
		if res.StatusCode != 301 || res.Header.Get("Location") != want {
			t.Fatalf("GET %s: %d Location %q, want 301 %q\n%s", uri, res.StatusCode, res.Header.Get("Location"), want, logOf())
		}
	}
}

// T-1096: trailing_slash_redirect "add" must keep "?" before the query.
func TestTrailingSlashAddInCaddy(t *testing.T) {
	bin := stockCaddy(t)
	const host = "tsa.e2e.test"
	p := models.ProxyHost{ID: 6, Domains: host, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 9,
		Enabled: true, TrailingSlashRedirect: "add"}
	listen, logOf := runScratchCaddy(t, bin, []any{BuildProxyRoute(p, nil)})
	for uri, want := range map[string]string{"/a": "/a/", "/a/b": "/a/b/", "/a?x=1&y=2": "/a/?x=1&y=2"} {
		res := scratchGet(t, listen, host, uri)
		if res.StatusCode != 301 || res.Header.Get("Location") != want {
			t.Fatalf("GET %s: %d Location %q, want 301 %q\n%s", uri, res.StatusCode, res.Header.Get("Location"), want, logOf())
		}
	}
}

// T-1090 item 2: redirect with Preserve path + Strip path prefix.
func TestRedirectStripPathPrefixInCaddy(t *testing.T) {
	bin := stockCaddy(t)
	const host = "rd.e2e.test"
	mk := func(id int64, domain, pfx string) models.RedirectionHost {
		return models.RedirectionHost{ID: id, Domains: domain, ForwardScheme: "https", ForwardDomain: "new.example.com",
			ForwardHTTPCode: 301, PreservePath: true, Enabled: true, RedirectStripPathPrefix: pfx}
	}
	listen, logOf := runScratchCaddy(t, bin, []any{
		BuildRedirectRoute(mk(3, host, "/old")),
		BuildRedirectRoute(mk(4, "slash."+host, "old/")), // no leading, trailing slash: same result
		BuildRedirectRoute(mk(5, "none."+host, "")),
	})
	cases := []struct{ host, uri, want string }{
		{host, "/old/a/b?x=1&y=2", "https://new.example.com/a/b?x=1&y=2"},
		{host, "/old", "https://new.example.com/"},
		{host, "/old/", "https://new.example.com/"},
		{host, "/older/a", "https://new.example.com/older/a"}, // whole segments only
		{host, "/other?q=1", "https://new.example.com/other?q=1"},
		{"slash." + host, "/old/a", "https://new.example.com/a"},
		{"none." + host, "/old/a?q=1", "https://new.example.com/old/a?q=1"},
	}
	for _, c := range cases {
		res := scratchGet(t, listen, c.host, c.uri)
		if res.StatusCode != 301 || res.Header.Get("Location") != c.want {
			t.Errorf("%s%s: %d Location %q, want 301 %q", c.host, c.uri, res.StatusCode, res.Header.Get("Location"), c.want)
		}
	}
	if t.Failed() {
		t.Log(logOf())
	}
}
