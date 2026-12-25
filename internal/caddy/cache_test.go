// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #304: Souin HTTP cache from a middleware profile.

func TestBuildCacheHandlerIsStrictByDefault(t *testing.T) {
	h := BuildCacheHandler(&models.CacheSettings{TTLSeconds: 300}, 7)
	// cache-handler v0.17.0 ignores handler-level ttl/stale/
	// default_cache_control; they must live under Configuration.DefaultCache
	// (the Caddyfile adapter's shape) to take effect.
	for _, k := range []string{"ttl", "stale", "default_cache_control", "allowed_http_verbs"} {
		if _, ok := h[k]; ok {
			t.Errorf("handler-level %q is silently ignored by cache-handler and must not be emitted: %v", k, h)
		}
	}
	conf, _ := h["Configuration"].(map[string]any)
	dc, _ := conf["DefaultCache"].(map[string]any)
	if h["handler"] != "cache" || dc["ttl"] != "300s" {
		t.Errorf("handler = %v", h)
	}
	// Both parts of the memory limit, and the storage they apply to.
	if b, _ := json.Marshal(dc["otter"]); string(b) != `{"configuration":{"size":2000},"found":true}` || dc["max_cacheable_body_bytes"] != 262144 {
		t.Errorf("no memory limit: otter %s, body %v", b, dc["max_cacheable_body_bytes"])
	}
	// In exactly this spelling: cache-handler ignores any other.
	if conf["SurrogateKeyDisabled"] != true {
		t.Errorf("the tag index, which never shrinks, is on: %v", conf)
	}
	if _, ok := dc["stale"]; ok {
		t.Error("stale is set: Souin v1.7.9 can then send a file twice in one response")
	}
	// A response with no Cache-Control must not be stored: Souin would
	// otherwise treat it as public.
	if dc["default_cache_control"] != "no-store" {
		t.Errorf("default_cache_control = %v, want no-store", dc["default_cache_control"])
	}
	if verbs, _ := json.Marshal(dc["allowed_http_verbs"]); string(verbs) != `["GET","HEAD"]` {
		t.Errorf("allowed_http_verbs = %s", verbs)
	}
	// Coalescing must be off: Souin otherwise merges concurrent same-URL
	// requests and hands everyone the first response, even no-store ones.
	if dc["disable_coalescing"] != true {
		t.Errorf("disable_coalescing = %v, want true", dc["disable_coalescing"])
	}
	// Every host has its own keys, on the path the visitor asked for: hosts
	// that send the same Host upstream, or strip a prefix, share nothing.
	if key, _ := dc["key"].(map[string]any); key["template"] != "host7-{http.request.method}-{http.request.scheme}-{http.request.host}-{http.request.orig_uri}" {
		t.Errorf("key = %v", dc["key"])
	}
	// Souin gives up after 10 seconds by itself: a slow file would be a 504.
	if to, _ := dc["timeout"].(map[string]any); to["backend"] != "120s" {
		t.Errorf("timeout = %v", dc["timeout"])
	}
}

func TestCacheSubrouteBypassesCredentialedAndExcludedRequests(t *testing.T) {
	b, _ := json.Marshal(BuildCacheSubroute(&models.CacheSettings{TTLSeconds: 300, ExcludeRegex: "^/api/"}, 7))
	got := string(b)
	for _, want := range []string{
		`"method":["GET","HEAD"]`,
		`"Authorization":{"pattern":"."}`,
		`"Cookie":{"pattern":"."}`,
		`"path_regexp":{"pattern":"^/api/"}`,
		`"handler":"cache"`,
		// A Set-Cookie response is marked private right after the cache,
		// so it is never stored and replayed to the next visitor; the CDN
		// cache headers Souin reads before Cache-Control are deleted too,
		// or the private marking would be ignored.
		`"require":{"headers":{"Set-Cookie":[]}}`,
		`"set":{"Cache-Control":["private"]}`,
		`"delete":["Souin-Cache-Control","Surrogate-Control","CDN-Cache-Control"]`,
		// An X-Souin-Storer from the upstream would crash Caddy.
		`"delete":["X-Souin-*","X-Caddyui-No-Cache-Control"]`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("subroute lacks %s:\n%s", want, got)
		}
	}
	// Only matching paths reach the cache: with no include pattern set the
	// matcher defaults to static files, so downloads and streams (held in
	// memory whole by cache-handler) never enter it.
	def, _ := json.Marshal(models.DefaultCacheIncludeRegex)
	if !strings.Contains(got, `"path_regexp":{"pattern":`+string(def)+`}`) {
		t.Errorf("default include matcher missing:\n%s", got)
	}
	b, _ = json.Marshal(BuildCacheSubroute(&models.CacheSettings{TTLSeconds: 300}, 7))
	if !strings.Contains(string(b), `"path_regexp":{"pattern":`+string(def)+`}`) {
		t.Errorf("empty include pattern did not default to static files:\n%s", b)
	}
	// An admin can widen (or narrow) the include pattern.
	b, _ = json.Marshal(BuildCacheSubroute(&models.CacheSettings{TTLSeconds: 300, IncludeRegex: `^/assets/`}, 7))
	if !strings.Contains(string(b), `"path_regexp":{"pattern":"^/assets/"}`) || strings.Contains(string(b), "woff2") {
		t.Errorf("custom include pattern not honoured:\n%s", b)
	}
}

func TestCacheHandlerRunsAfterWAFAndBeforeTheUpstream(t *testing.T) {
	host := models.ProxyHost{Domains: "app.example.com", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true}
	plain, _ := json.Marshal(BuildProxyRoute(host, nil))
	if strings.Contains(string(plain), `"handler":"cache"`) {
		t.Fatal("a host without a cache got a cache handler")
	}
	host.WAF = &models.WAFSettings{Mode: models.WAFModeBlock, CRS: true, Paranoia: 1}
	host.Cache = &models.CacheSettings{TTLSeconds: 300}
	b, _ := json.Marshal(BuildProxyRoute(host, nil))
	got := string(b)
	wi, ci, ri := strings.Index(got, `"handler":"waf"`), strings.Index(got, `"handler":"cache"`), strings.Index(got, `"handler":"reverse_proxy"`)
	if !(0 <= wi && wi < ci && ci < ri) {
		t.Errorf("want waf < cache < reverse_proxy (waf=%d cache=%d proxy=%d):\n%s", wi, ci, ri, got)
	}
	// A zero TTL adds nothing (never a half-configured cache).
	host.Cache = &models.CacheSettings{}
	if b, _ := json.Marshal(BuildProxyRoute(host, nil)); strings.Contains(string(b), `"handler":"cache"`) {
		t.Error("a zero-TTL cache produced a handler")
	}
}

func TestHasCacheModuleUsesAdaptAndNeverLoadsConfig(t *testing.T) {
	var hits []string
	mk := func(adaptStatus int, body string) *Client {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits = append(hits, r.Method+" "+r.URL.Path)
			w.WriteHeader(adaptStatus)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		return &Client{AdminURL: srv.URL, HTTP: srv.Client()}
	}
	if present, known := mk(200, `{"result":{"apps":{}}}`).HasCacheModule(); !present || !known {
		t.Errorf("module present: got present=%v known=%v", present, known)
	}
	if present, known := mk(400, `{"error":"adapting config using caddyfile: Caddyfile:2: unrecognized global option: caddyui_cache_tester"}`).HasCacheModule(); present || !known {
		t.Errorf("module missing: got present=%v known=%v", present, known)
	}
	if present, known := mk(500, `{"error":"something unrelated"}`).HasCacheModule(); present || known {
		t.Errorf("an unrelated failure must be 'unknown', never 'missing': present=%v known=%v", present, known)
	}
	for _, h := range hits {
		if h != "POST /adapt" {
			t.Errorf("the probe made a %q request; it must only ever /adapt (a /load would reconfigure the live Caddy)", h)
		}
	}
}

// When a Caddy with the cache module is around, the generated config must
// pass `caddy validate` (like TestCertificateKeyTypesValidateInRealCaddy).
// A plain Caddy rejects the unknown cache handler, which is how the test
// tells the two apart and skips.
func TestCacheConfigValidatesInRealCaddy(t *testing.T) {
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Skip("SKIPPED: no `caddy` binary on PATH, so `caddy validate` did not run")
	}
	host := models.ProxyHost{Domains: "app.example.com", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true,
		Cache: &models.CacheSettings{TTLSeconds: 300, ExcludeRegex: "^/api/"}}
	cfg := map[string]any{"admin": map[string]any{"disabled": true}, "apps": map[string]any{
		"http": map[string]any{"servers": map[string]any{"srv0": map[string]any{
			"listen": []any{":0"},
			"routes": []any{BuildProxyRoute(host, nil)},
		}}},
	}}
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(t.TempDir(), "caddy.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "validate", "--config", path)
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+t.TempDir(), "XDG_CONFIG_HOME="+t.TempDir(), "HOME="+t.TempDir())
	if out, err := cmd.CombinedOutput(); err != nil {
		if strings.Contains(string(out), "unknown module: http.handlers.cache") {
			t.Skipf("SKIPPED: this caddy has no cache module, so validate cannot check the cache config: %s", out)
		}
		t.Fatalf("caddy validate: %v\n%s\nconfig: %s", err, out, raw)
	}
}
