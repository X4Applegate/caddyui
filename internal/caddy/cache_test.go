// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #304: Souin HTTP cache from a middleware profile.

func TestBuildCacheHandlerIsStrictByDefault(t *testing.T) {
	h := BuildCacheHandler(&models.CacheSettings{TTLSeconds: 300, StaleSeconds: 60})
	if h["handler"] != "cache" || h["ttl"] != "300s" || h["stale"] != "60s" {
		t.Errorf("handler = %v", h)
	}
	// A response with no Cache-Control must not be stored: Souin would
	// otherwise treat it as public.
	if h["default_cache_control"] != "no-store" {
		t.Errorf("default_cache_control = %v, want no-store", h["default_cache_control"])
	}
	if verbs, _ := json.Marshal(h["allowed_http_verbs"]); string(verbs) != `["GET","HEAD"]` {
		t.Errorf("allowed_http_verbs = %s", verbs)
	}
	// The cache key always includes the host: no key override is emitted,
	// so there is no disable_host / cache_keys path to another host's entry.
	for _, k := range []string{"key", "cache_keys"} {
		if _, ok := h[k]; ok {
			t.Errorf("handler must not carry a %q override: %v", k, h)
		}
	}
	// No stale window unless the operator asked for one.
	if _, ok := BuildCacheHandler(&models.CacheSettings{TTLSeconds: 10})["stale"]; ok {
		t.Error("stale emitted for a zero stale window")
	}
}

func TestCacheSubrouteBypassesCredentialedAndExcludedRequests(t *testing.T) {
	b, _ := json.Marshal(BuildCacheSubroute(&models.CacheSettings{TTLSeconds: 300, ExcludeRegex: "^/api/"}))
	got := string(b)
	for _, want := range []string{
		`"method":["GET","HEAD"]`,
		`"Authorization":{"pattern":"."}`,
		`"Cookie":{"pattern":"."}`,
		`"path_regexp":{"pattern":"^/api/"}`,
		`"handler":"cache"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("subroute lacks %s:\n%s", want, got)
		}
	}
	// Without an exclude pattern there is no path matcher.
	b, _ = json.Marshal(BuildCacheSubroute(&models.CacheSettings{TTLSeconds: 300}))
	if strings.Contains(string(b), "path_regexp") {
		t.Errorf("empty exclude pattern produced a path matcher:\n%s", b)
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
	if present, known := mk(400, `{"error":"adapting config using caddyfile: cache is not a registered directive, at Caddyfile:2"}`).HasCacheModule(); present || !known {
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
