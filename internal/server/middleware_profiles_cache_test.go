// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #304: Souin HTTP cache in middleware profiles.

func cacheProfileForm(name string, extra url.Values) url.Values {
	v := url.Values{"name": {name}, "cache_enabled": {"on"}, "cache_ttl_seconds": {"300"},
		"cache_include_regex": {`^/assets/`}, "cache_exclude_regex": {"^/api/"}}
	for k, vals := range extra {
		v[k] = vals
	}
	return v
}

// setCacheModule makes the fake Caddy answer the module probe like a Caddy
// that has (or lacks) the Souin cache module.
func setCacheModule(f *layer4FakeAdmin, mode string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch mode {
	case "present":
		f.adaptStatus, f.adaptBody = http.StatusOK, `{"result":{"apps":{}}}`
	case "missing":
		f.adaptStatus, f.adaptBody = http.StatusBadRequest, `{"error":"adapting config using caddyfile: Caddyfile:2: unrecognized global option: caddyui_cache_tester"}`
	case "broken":
		f.adaptStatus, f.adaptBody = http.StatusInternalServerError, `{"error":"unrelated"}`
	}
}

func TestProfileCacheOverlayAndValidation(t *testing.T) {
	prof := &models.MiddlewareProfile{Name: "cache", CacheEnabled: true, CacheTTLSeconds: 300, CacheIncludeRegex: `^/assets/`, CacheExcludeRegex: "^/api/"}
	h := models.ProxyHost{}
	applyProfileToHost(&h, prof)
	if h.Cache == nil || h.Cache.TTLSeconds != 300 || h.Cache.IncludeRegex != `^/assets/` || h.Cache.ExcludeRegex != "^/api/" {
		t.Fatalf("cache not carried to the host copy: %+v", h.Cache)
	}
	// Off (or enabled without a TTL) carries nothing.
	for _, p := range []*models.MiddlewareProfile{{}, {CacheEnabled: true}} {
		h2 := models.ProxyHost{}
		applyProfileToHost(&h2, p)
		if h2.Cache != nil {
			t.Errorf("profile %+v attached a cache", p)
		}
	}

	// A client-certificate (mTLS) host never gets the cache: its responses
	// are often per-client and carry no cookie to bypass on.
	mtls := models.ProxyHost{ClientAuthMode: "require_and_verify"}
	applyProfileToHost(&mtls, prof)
	if mtls.Cache != nil {
		t.Errorf("cache attached to an mTLS host: %+v", mtls.Cache)
	}

	ok := func() *models.MiddlewareProfile {
		return &models.MiddlewareProfile{Name: "p", CacheEnabled: true, CacheTTLSeconds: 300, CacheIncludeRegex: `^/assets/`, CacheExcludeRegex: "^/api/"}
	}
	if msg := validateMiddlewareProfile(ok()); msg != "" {
		t.Fatalf("valid cache profile refused: %s", msg)
	}
	for name, mod := range map[string]func(*models.MiddlewareProfile){
		"ttl 0 enabled": func(p *models.MiddlewareProfile) { p.CacheTTLSeconds = 0 },
		"ttl too large": func(p *models.MiddlewareProfile) { p.CacheTTLSeconds = 31 * 24 * 3600 },
		"bad regex":     func(p *models.MiddlewareProfile) { p.CacheExcludeRegex = "[" },
		"bad include":   func(p *models.MiddlewareProfile) { p.CacheIncludeRegex = "[" },
		"huge regex":    func(p *models.MiddlewareProfile) { p.CacheExcludeRegex = strings.Repeat("a", 513) },
		"newline regex": func(p *models.MiddlewareProfile) { p.CacheExcludeRegex = "^/a/\n^/b/" },
	} {
		p := ok()
		mod(p)
		if msg := validateMiddlewareProfile(p); msg == "" {
			t.Errorf("%s was accepted", name)
		}
	}
	if msg := validateMiddlewareProfile(&models.MiddlewareProfile{Name: "x"}); msg != "" {
		t.Errorf("a cache-off profile was refused: %s", msg)
	}
	// Turning the cache off clears its fields, like the WAF.
	offReq := httptest.NewRequest(http.MethodPost, "/middleware-profiles",
		strings.NewReader(url.Values{"name": {"x"}, "cache_ttl_seconds": {"300"}, "cache_include_regex": {`^/assets/`}, "cache_exclude_regex": {"^/api/"}}.Encode()))
	offReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	off := parseMiddlewareProfileForm(offReq)
	if off.CacheEnabled || off.CacheTTLSeconds != 0 || off.CacheIncludeRegex != "" || off.CacheExcludeRegex != "" {
		t.Errorf("a cache-off profile kept cache fields: %+v", off)
	}
}

func TestCacheProfileIsRefusedWhenCaddyHasNoCacheModuleAndAllowedWhenItDoes(t *testing.T) {
	f := newL4Fleet(t)
	setCacheModule(f.fSource, "missing")
	rec := httptest.NewRecorder()
	f.s.createMiddlewareProfile(rec, cookieReq(t, "/middleware-profiles", cacheProfileForm("Cache", nil), f.source))
	if rec.Code == http.StatusSeeOther || !strings.Contains(rec.Body.String(), "caddyui-caddy:cache-tester") {
		t.Fatalf("a cache profile was accepted for a Caddy without the module (%d)", rec.Code)
	}
	if rows, _ := models.ListMiddlewareProfiles(f.conn); len(rows) != 0 {
		t.Fatal("the refused profile was stored")
	}
	// A profile with the cache off never needs the module.
	if f.createProfile(t, profileForm("No cache", nil)) == nil {
		t.Fatal("setup")
	}
	// Module present: fine, and the fields round-trip.
	setCacheModule(f.fSource, "present")
	prof := f.createProfile(t, cacheProfileForm("Cache", nil))
	if !prof.CacheEnabled || prof.CacheTTLSeconds != 300 || prof.CacheIncludeRegex != `^/assets/` || prof.CacheExcludeRegex != "^/api/" {
		t.Errorf("stored cache fields = %+v", prof)
	}
	// Could not ask (Caddy errors for another reason): do not block on it.
	setCacheModule(f.fSource, "broken")
	rec = httptest.NewRecorder()
	f.s.createMiddlewareProfile(rec, cookieReq(t, "/middleware-profiles", cacheProfileForm("Cache2", nil), f.source))
	if rec.Code != http.StatusSeeOther {
		t.Errorf("an unreachable/odd Caddy blocked the save (%d)", rec.Code)
	}
}

func TestEditingACacheProfileChecksEveryServerThatUsesIt(t *testing.T) {
	f := newL4Fleet(t)
	setDefaultTargets(t, f.conn, f.source, f.edge1)
	setCacheModule(f.fSource, "present")
	setCacheModule(f.fEdge1, "present")
	prof := f.createProfile(t, profileForm("SSO", nil)) // cache off at first
	f.createProxy(t, "app.example.com", url.Values{"middleware_profile_id": {strconv.FormatInt(prof.ID, 10)}})
	if len(f.proxyHosts(t, f.edge1)) != 1 {
		t.Fatal("setup: no copy on the edge")
	}
	setCacheModule(f.fEdge1, "missing")
	pid := strconv.FormatInt(prof.ID, 10)
	rec := httptest.NewRecorder()
	f.s.updateMiddlewareProfile(rec, withChiURLParam(cookieReq(t, "/middleware-profiles/"+pid, cacheProfileForm("SSO", nil), f.source), "id", pid))
	if rec.Code == http.StatusSeeOther || !strings.Contains(rec.Body.String(), "Edge 1") {
		t.Fatalf("enabling the cache was allowed although a server using the profile lacks the module (%d)", rec.Code)
	}
	if got, _ := models.GetMiddlewareProfile(f.conn, prof.ID); got.CacheEnabled {
		t.Error("the refused edit changed the profile")
	}
	setCacheModule(f.fEdge1, "present")
	rec = httptest.NewRecorder()
	f.s.updateMiddlewareProfile(rec, withChiURLParam(cookieReq(t, "/middleware-profiles/"+pid, cacheProfileForm("SSO", nil), f.source), "id", pid))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("with the module everywhere the edit was refused: %d", rec.Code)
	}
}

func TestAttachingACacheProfileToAHostNeedsTheModuleOnThatServer(t *testing.T) {
	f := newL4Fleet(t)
	setCacheModule(f.fSource, "present")
	prof := f.createProfile(t, cacheProfileForm("Cache", nil))
	setCacheModule(f.fSource, "missing")
	form := url.Values{"domains": {"app.example.com"}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.10"}, "forward_port": {"8080"}, "enabled": {"on"},
		"middleware_profile_id": {strconv.FormatInt(prof.ID, 10)}}
	rec := httptest.NewRecorder()
	f.s.createProxyHost(rec, cookieReq(t, "/proxy-hosts", form, f.source))
	if rec.Code == http.StatusSeeOther {
		t.Fatal("a host with a cache profile was saved on a Caddy without the cache module")
	}
	if len(f.proxyHosts(t, f.source)) != 0 {
		t.Fatal("the refused host was stored")
	}
}

func TestSyncWritesTheCacheHandlerForHostsOnACacheProfile(t *testing.T) {
	f := newL4Fleet(t)
	setCacheModule(f.fSource, "present")
	prof := f.createProfile(t, cacheProfileForm("Cache", nil))
	f.createProxy(t, "app.example.com", url.Values{"middleware_profile_id": {strconv.FormatInt(prof.ID, 10)}})
	f.createProxy(t, "plain.example.com", nil)
	routes := f.lastSrv0Routes(t, f.source)
	for _, want := range []string{`"handler":"cache"`, `"ttl":"300s"`, `"SurrogateKeyDisabled":true`, `"otter":{"configuration":{"size":2000},"found":true}`, `"default_cache_control":"no-store"`, `"disable_coalescing":true`, `"path_regexp":{"pattern":"^/assets/"}`, `"Authorization"`, `"Cookie"`} {
		if !strings.Contains(routes, want) {
			t.Errorf("live route lacks %s:\n%.900s", want, routes)
		}
	}
	if strings.Contains(routes, "disable_host") {
		t.Errorf("the cache key must always include the host:\n%.900s", routes)
	}
	if n := strings.Count(routes, `"handler":"cache"`); n != 1 {
		t.Errorf("%d cache handlers for 2 hosts, want 1 (only app.example.com)", n)
	}
	for _, h := range f.proxyHosts(t, f.source) {
		if h.Cache != nil {
			t.Errorf("cache settings were stored on host %s", h.Domains)
		}
	}
}

func TestFriendlyCaddyErrorExplainsAMissingCacheModule(t *testing.T) {
	msg := friendlyCaddyError(`loading new config: unknown module: http.handlers.cache`)
	if !strings.Contains(msg, "turn the cache off") || !strings.Contains(msg, "caddyui-caddy:cache-tester") {
		t.Errorf("no hint added: %s", msg)
	}
}

func TestProfileFormShowsTheCacheSectionWithSafeDefaults(t *testing.T) {
	f := newL4Fleet(t)
	rec := httptest.NewRecorder()
	f.s.newMiddlewareProfile(rec, cookieReq(t, "/middleware-profiles/new", nil, f.source))
	body := rec.Body.String()
	for _, want := range []string{`name="cache_enabled"`, `name="cache_ttl_seconds"`, `name="cache_include_regex"`, `name="cache_exclude_regex"`, "HTTP cache", "no-store", "woff2", "X-API-Key", "Do not use this in production"} {
		if !strings.Contains(body, want) {
			t.Errorf("the profile form is missing %q", want)
		}
	}
	if strings.Contains(body, `name="cache_enabled" checked`) {
		t.Error("a new profile must not default to an enabled cache")
	}
	for _, lang := range []string{"en", "zh-CN"} {
		if got := translations().T(lang, "page.middleware_profile_form.cache_warning"); !strings.Contains(got, "applegater/caddyui-caddy:cache-tester") {
			t.Errorf("%s warning = %q", lang, got)
		}
	}
	// The section is translated, not English-only like the WAF section.
	if got := translations().T("zh-CN", "page.middleware_profile_form.cache_title"); got != "HTTP 缓存" {
		t.Errorf("zh-CN cache title = %q", got)
	}
	if got := translations().T("zh-CN", "page.middleware_profile_form.cache_intro"); !strings.Contains(got, "缓存键始终包含主机名") {
		t.Errorf("zh-CN cache intro = %q", got)
	}
	if got := translations().T("en", "page.middleware_profile_form.cache_enable"); !strings.Contains(got, "Enable the HTTP cache") {
		t.Errorf("en cache enable = %q", got)
	}
}

// The cache storage is shared by all hosts, so a non-admin gets none of it: a
// profile's cache is left off their host, and no cache handler of theirs is
// accepted, not even the one a profile builds.
func TestNonAdminHostsNeverGetTheCache(t *testing.T) {
	f := newL4Fleet(t)
	setCacheModule(f.fSource, "present")
	prof := f.createProfile(t, cacheProfileForm("Cache", nil))
	uid, err := models.CreateUser(f.conn, "tenant@example.test", "x", "Tenant", models.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	host := func(owner int64, domain string) models.ProxyHost {
		id, err := models.CreateProxyHost(f.conn, f.source, owner, &models.ProxyHost{Domains: domain, ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := models.SetProxyHostProfile(f.conn, id, prof.ID); err != nil {
			t.Fatal(err)
		}
		p, err := models.GetProxyHost(f.conn, id)
		if err != nil {
			t.Fatal(err)
		}
		return *p
	}
	got := f.s.applyMiddlewareProfiles([]models.ProxyHost{host(0, "admin.example.com"), host(uid, "tenant.example.com")})
	if got[0].Cache == nil || got[1].Cache != nil {
		t.Errorf("cache on admin host = %v, on tenant host = %v", got[0].Cache, got[1].Cache)
	}
	if why := f.s.tenantRouteViolation(caddy.BuildProxyRoute(got[1], nil)); why != "" {
		t.Errorf("the tenant's host with that profile is refused: %s", why)
	}
	for name, h := range map[string]any{
		"profile's own": caddy.BuildCacheHandler(&models.CacheSettings{TTLSeconds: 300}, 1),
		"with bypass":   caddy.BuildCacheSubroute(&models.CacheSettings{TTLSeconds: 300}, 1),
	} {
		if why := f.s.tenantRouteViolation(map[string]any{"match": []any{map[string]any{"host": []any{"tenant.example.com"}}}, "handle": []any{h}}); why == "" {
			t.Errorf("a non-admin's %s cache handler was allowed", name)
		}
	}
}

// A host's deployment targets need the module too.
func TestCacheProfileChecksDeploymentTargets(t *testing.T) {
	f := newL4Fleet(t)
	setCacheModule(f.fSource, "present")
	prof := f.createProfile(t, cacheProfileForm("Cache", nil))
	setCacheModule(f.fEdge1, "missing")
	save := func(extra url.Values) *httptest.ResponseRecorder {
		form := url.Values{"domains": {"app.example.com"}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.10"}, "forward_port": {"8080"}, "enabled": {"on"},
			"middleware_profile_id": {strconv.FormatInt(prof.ID, 10)}, "deploy_to": {strconv.FormatInt(f.edge1, 10)}}
		for k, v := range extra {
			form[k] = v
		}
		rec := httptest.NewRecorder()
		f.s.createProxyHost(rec, cookieReq(t, "/proxy-hosts", form, f.source))
		return rec
	}
	if rec := save(nil); rec.Code == http.StatusSeeOther || !strings.Contains(rec.Body.String(), "Edge 1") {
		t.Errorf("deploying to a server without the module was allowed: %d", rec.Code)
	}
	if rec := save(url.Values{"node_local": {"on"}}); rec.Code != http.StatusSeeOther {
		t.Errorf("a node-local host was refused because of another server: %d", rec.Code)
	}
}
