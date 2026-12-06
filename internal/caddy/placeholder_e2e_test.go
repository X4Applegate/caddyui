// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// stockCaddy returns a caddy binary for e2e tests that need only standard
// modules: $CADDY_BIN, else `caddy` on PATH. Without one the test is skipped
// locally but FAILS in CI (CI=true): CI's "Fetch Caddy v2.11.9 for the e2e
// tests" step sets CADDY_BIN, and a silent skip there would mean these
// redirect and placeholder checks never ran (T-1090 review, L3).
func stockCaddy(t *testing.T) string {
	t.Helper()
	if b := os.Getenv("CADDY_BIN"); b != "" {
		return b
	}
	b, err := exec.LookPath("caddy")
	if err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatal("CI=true but no caddy binary: set CADDY_BIN (ci.yml step \"Fetch Caddy v2.11.9 for the e2e tests\") or put caddy on PATH; these e2e tests must not skip in CI")
		}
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

// scratchGet sends one request and returns the response as Caddy sent it.
// It uses Transport.RoundTrip, not http.Client: the client parses Location
// before CheckRedirect runs and errors out on a tab or other control
// character in it, which would hide the very Location the redirect tests
// need to see.
func scratchGet(t *testing.T, listen, host, uri string) *http.Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+listen+uri, nil)
	req.Host = host
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	res, err := tr.RoundTrip(req)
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
		// The prefix is matched case-sensitively against the escaped path
		// (Caddy's rewrite path_regexp), so these keep it (T-1090 review L4).
		{host, "/Old/a", "https://new.example.com/Old/a"},
		{host, "/%6Fld/a", "https://new.example.com/%6Fld/a"},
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

// browserResolve resolves a Location value against base roughly the way a
// browser's WHATWG URL parser does, which Go's net/url alone does not: it
// trims leading/trailing C0 controls and spaces, drops every tab, CR and LF,
// reads "\" as "/" (http and https are "special" schemes), and reads any run
// of two or more slashes after the scheme as "//" ("///evil/" is host evil).
// Without this step net/url treats "/\evil.com" and "///evil/" as paths on
// this host, while a browser goes to evil. Over-approximates on purpose: a
// "\" in a query is turned into "/" as well, which can only make a Location
// look less safe.
func browserResolve(base *url.URL, loc string) (*url.URL, error) {
	loc = strings.TrimFunc(loc, func(r rune) bool { return r <= 0x20 })
	loc = strings.NewReplacer("\t", "", "\n", "", "\r", "", `\`, "/").Replace(loc)
	scheme := ""
	if i := strings.Index(loc, ":"); i > 0 && !strings.ContainsAny(loc[:i], "/?#") {
		scheme, loc = loc[:i+1], loc[i+1:]
	}
	if strings.HasPrefix(loc, "//") {
		loc = "//" + strings.TrimLeft(loc, "/")
	}
	ref, err := url.Parse(scheme + loc)
	if err != nil {
		return nil, err
	}
	return base.ResolveReference(ref), nil
}

// sameOrigin reports whether Location loc, served for base, keeps a browser
// on base's scheme and host.
func sameOrigin(base *url.URL, loc string) bool {
	u, err := browserResolve(base, loc)
	return err == nil && u.Scheme == base.Scheme && u.Host == base.Host
}

func TestBrowserResolveSeesOpenRedirects(t *testing.T) {
	base, _ := url.Parse("https://site.example/x/y")
	for _, loc := range []string{"//evil.com", "/\\evil.com", "/\t/evil.com", "\\\\evil.com", "//evil\u3002com/",
		"//134744072/", "///evil/", "https://evil.com/", "https:///evil.com/", " //evil.com", "/\n/evil.com", "/\\\t\\evil"} {
		if sameOrigin(base, loc) {
			t.Errorf("browserResolve calls %q same-origin; a browser leaves the host", loc)
		}
	}
	for _, loc := range []string{"/evil.com", "/a/b?x=1&y=2", "/a/", "/evil\u3002com/", "/134744072/", "a/b", "/a b", "?q=//evil.com", "https://site.example/a", "/caf\u00e9"} {
		if !sameOrigin(base, loc) {
			t.Errorf("browserResolve calls %q cross-origin; it stays on the host", loc)
		}
	}
}

// T-1090 and T-1096 review, M1: the trailing-slash redirects built Location
// from the request path, so a crafted path sent the browser to another host
// (Add since v2.9.61: "//evil" -> "//evil/"; Remove, unreleased:
// "/%5Cevil.com/" -> "/\evil.com"). Every probe must either not redirect or
// redirect to a Location a browser resolves on this host. want "" means no
// redirect (the request goes on to the dead upstream, 502).
func TestTrailingSlashRedirectStaysOnHostInCaddy(t *testing.T) {
	bin := stockCaddy(t)
	const host = "or.e2e.test"
	mk := func(id int64, domain, mode string) models.ProxyHost {
		return models.ProxyHost{ID: id, Domains: domain, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 9,
			Enabled: true, TrailingSlashRedirect: mode}
	}
	listen, logOf := runScratchCaddy(t, bin, []any{
		BuildProxyRoute(mk(7, "rm."+host, "remove"), nil),
		BuildProxyRoute(mk(8, "add."+host, "add"), nil),
	})
	cases := []struct{ host, uri, want string }{
		// Remove (T-1090 M1). Caddy cleans "//" and "%2F%2F" away before the
		// match, so those stay on the host; "\" and a tab are refused.
		{"rm." + host, "/%5Cevil.com/", ""},
		{"rm." + host, "/%09/evil.com/", ""},
		{"rm." + host, "//evil.com/", "/evil.com"},
		{"rm." + host, "/%2F%2Fevil.com/", ""}, // T-1129: raw %2F is never redirected
		{"rm." + host, "//evil%E3%80%82com/", "/evil\u3002com"},
		{"rm." + host, "/%5Cevil%E3%80%82com/", ""},
		{"rm." + host, "/%0A/evil.com/", ""},
		{"rm." + host, "/%20/evil.com/", ""},
		{"rm." + host, "/a%5Cb/", ""},   // "\" later in the path: not redirected either
		{"rm." + host, "/a%3Fb/", ""},   // decoded "?" would change the target
		{"rm." + host, "/a%2525b/", ""}, // decoded "%" would be decoded again
		// false-positive controls: ordinary paths still redirect
		{"rm." + host, "/a/b/?x=1", "/a/b?x=1"},
		{"rm." + host, "/caf%C3%A9/", "/caf\u00e9"},
		{"rm." + host, "/a%20b/", "/a b"},
		// Add (T-1096 M1)
		{"add." + host, "//evil", "/evil/"},
		{"add." + host, "//134744072", "/134744072/"},
		{"add." + host, "/%2F%2Fevil", ""}, // T-1129
		{"add." + host, "//evil%E3%80%82com", "/evil\u3002com/"},
		{"add." + host, "/%09/evil", ""},
		{"add." + host, "/%5Cevil", ""},
		{"add." + host, "/%5C%5Cevil", ""},
		{"add." + host, "/a%3Fb", ""},
		// T-1129: an encoded slash inside a segment would become a real one
		{"add." + host, "/a%2Fb", ""},
		{"add." + host, "/a%2fb", ""},
		{"rm." + host, "/a%2Fb/", ""},
		{"rm." + host, "/a%2fb/", ""},
		{"rm." + host, "/x/a%2Fb/", ""},
		// false-positive controls
		{"add." + host, "/a/b?x=1", "/a/b/?x=1"},
		{"add." + host, "/a%2Cb", "/a,b/"},
		{"rm." + host, "/a%2Cb/", "/a,b"},
		{"add." + host, "/a", "/a/"},
		{"add." + host, "/a/b.css", ""}, // has an extension: never redirected
	}
	for _, c := range cases {
		res := scratchGet(t, listen, c.host, c.uri)
		loc := res.Header.Get("Location")
		base, _ := url.Parse("https://" + c.host + "/")
		if loc != "" && !sameOrigin(base, loc) {
			t.Errorf("OPEN REDIRECT %s%s: %d Location %q leaves %s", c.host, c.uri, res.StatusCode, loc, c.host)
			continue
		}
		switch {
		case c.want == "" && (res.StatusCode == 301 || loc != ""):
			t.Errorf("%s%s: %d Location %q, want no redirect", c.host, c.uri, res.StatusCode, loc)
		case c.want != "" && (res.StatusCode != 301 || loc != c.want):
			t.Errorf("%s%s: %d Location %q, want 301 %q", c.host, c.uri, res.StatusCode, loc, c.want)
		}
	}
	if t.Failed() {
		t.Log(logOf())
	}
}
