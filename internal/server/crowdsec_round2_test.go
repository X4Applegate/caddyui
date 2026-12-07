// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #183, review round 2.

// --- 1. A non-admin cannot widen an exclusion an administrator granted ---

func TestCrowdSecSkipOnSaveRule(t *testing.T) {
	admin := &models.User{ID: 1, Role: models.RoleAdmin, IsAdmin: true}
	tenant := &models.User{ID: 2, Role: models.RoleUser}
	on, off := true, false
	cases := []struct {
		name               string
		cu                 *models.User
		submitted          *bool
		stored, changed    bool
		wantSkip, wantDrop bool
	}{
		{"admin sets", admin, &on, false, false, true, false},
		{"admin clears", admin, &off, true, false, false, false},
		{"admin keeps on a scope change", admin, &on, true, true, true, false},
		{"admin API keeps stored", admin, nil, true, true, true, false},
		{"tenant cannot set", tenant, &on, false, false, false, false},
		{"tenant cannot clear", tenant, &off, true, false, true, false},
		{"tenant keeps it unchanged", tenant, nil, true, false, true, false},
		{"tenant scope change drops it", tenant, &on, true, true, false, true},
		{"tenant scope change, nothing to drop", tenant, &on, false, true, false, false},
		{"no user", nil, &on, true, true, false, true},
	}
	for _, tc := range cases {
		skip, dropped := crowdSecSkipOnSave(tc.cu, tc.submitted, tc.stored, tc.changed)
		if skip != tc.wantSkip || dropped != tc.wantDrop {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", tc.name, skip, dropped, tc.wantSkip, tc.wantDrop)
		}
	}
}

func TestCrowdSecScopeChanged(t *testing.T) {
	p := func(domains, path, typ string) *models.ProxyHost {
		return &models.ProxyHost{Domains: domains, PathMatcher: path, PathMatcherType: typ}
	}
	for _, tc := range []struct {
		name     string
		old, cur *models.ProxyHost
		want     bool
	}{
		{"same", p("a.test,b.test", "/status", ""), p("a.test,b.test", "/status", ""), false},
		{"order and case", p("a.test,b.test", "", ""), p("B.test, a.test", "", ""), false},
		{"prefix is the default type", p("a.test", "/s", ""), p("a.test", "/s", "prefix"), false},
		{"domain added", p("a.test", "", ""), p("a.test,b.test", "", ""), true},
		{"domain replaced", p("a.test", "", ""), p("c.test", "", ""), true},
		{"path removed", p("a.test", "/status", ""), p("a.test", "", ""), true},
		{"path widened", p("a.test", "/status", ""), p("a.test", "/", ""), true},
		{"path type", p("a.test", "/s.*", ""), p("a.test", "/s.*", "regexp"), true},
	} {
		if got := proxyCrowdSecScopeChanged(tc.old, tc.cur); got != tc.want {
			t.Errorf("proxy %s: %v", tc.name, got)
		}
	}
	if redirectCrowdSecScopeChanged(&models.RedirectionHost{Domains: "a.test"}, &models.RedirectionHost{Domains: "a.test", ForwardDomain: "x"}) {
		t.Error("redirect: only the target changed")
	}
	if !redirectCrowdSecScopeChanged(&models.RedirectionHost{Domains: "a.test"}, &models.RedirectionHost{Domains: "*.test"}) {
		t.Error("redirect: domains changed")
	}
	j1 := `{"match":[{"host":["a.test"]}],"handle":[{"handler":"static_response"}]}`
	j1b := `{ "handle":[{"handler":"static_response"}], "match":[{"host":["a.test"]}] }`
	j2 := `{"handle":[{"handler":"static_response"}]}`
	r := func(json, src, listen string) *models.RawRoute {
		return &models.RawRoute{JSONData: json, CaddyfileSrc: src, Listen: listen}
	}
	for _, tc := range []struct {
		name     string
		old, cur *models.RawRoute
		want     bool
	}{
		{"same JSON, spacing", r(j1, "", ""), r(j1b, "", ""), false},
		{"text not resubmitted", r(j1, "a.test {\n}", ""), r(j1, "", ""), false},
		{"JSON widened to every host", r(j1, "", ""), r(j2, "", ""), true},
		{"other text", r(j1, "a.test {\n}", ""), r(j1, "b.test {\n}", ""), true},
		{"listen added", r(j1, "", ""), r(j1, "", `[":7070"]`), true},
		{"listen order", r(j1, "", `[":1",":2"]`), r(j1, "", `[":2",":1"]`), false},
	} {
		if got := rawCrowdSecScopeChanged(tc.old, tc.cur); got != tc.want {
			t.Errorf("raw %s: %v", tc.name, got)
		}
	}
}

// excludeAs sets crowdsec_skip as an administrator would.
func excludeProxy(t *testing.T, f *crowdSecSyncFixture, id int64) {
	t.Helper()
	if err := models.SetProxyHostCrowdSecSkip(f.conn, id, true); err != nil {
		t.Fatal(err)
	}
}

func TestNonAdminScopeChangeRemovesTheExclusion(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	f.enableCrowdSec(t, "http://crowdsec:7422/")
	s, conn, sid := f.s, f.conn, f.sid
	post := func(u *models.User, path string, values url.Values, id int64, handler func(http.ResponseWriter, *http.Request)) string {
		t.Helper()
		rec := httptest.NewRecorder()
		handler(rec, asUser(postForm(t, path, values), sid, u, map[string]string{"id": strconv.FormatInt(id, 10)}))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: status %d: %s", path, rec.Code, rec.Body.String())
		}
		return rec.Header().Get("Location")
	}
	srv0Loads := func(from int) []map[string][]string {
		f.mu.Lock()
		defer f.mu.Unlock()
		var out []map[string][]string
		for _, l := range f.loads[from:] {
			var cfg map[string]any
			if err := json.Unmarshal([]byte(l), &cfg); err != nil {
				t.Fatal(err)
			}
			out = append(out, routesByKey(cfg, "srv0"))
		}
		return out
	}
	nLoads := func() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.loads) }

	// --- proxy host ---
	ph := models.ProxyHost{Domains: "status.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080,
		Enabled: true, SSLEnabled: true, PathMatcher: "/status"}
	pid, err := models.CreateProxyHost(conn, sid, f.tenant.ID, &ph)
	if err != nil {
		t.Fatal(err)
	}
	excludeProxy(t, f, pid)
	form := func(domains, path string) url.Values {
		return formFor(map[string]string{"domains": domains, "forward_scheme": "http", "forward_host": "203.0.113.10",
			"forward_port": "8080", "enabled": "on", "ssl_enabled": "on", "path_matcher": path})
	}
	skipOf := func() bool { p, _ := models.GetProxyHost(conn, pid); return p.CrowdSecSkip }
	// Unchanged scope: kept, no notice.
	if loc := post(f.tenant, "/proxy-hosts/x", form("status.example.test", "/status"), pid, s.updateProxyHost); !skipOf() || strings.Contains(loc, "crowdsec_notice") {
		t.Fatalf("an unchanged save: skip=%v location=%s", skipOf(), loc)
	}
	// Whole site instead of /status: removed, with a notice; and no
	// config Caddy is given (the save preview is applied) has the wider
	// route without crowdsec.
	n0 := nLoads()
	loc := post(f.tenant, "/proxy-hosts/x", form("status.example.test", ""), pid, s.updateProxyHost)
	if skipOf() {
		t.Fatal("widening the path kept the exclusion")
	}
	if !strings.Contains(loc, "crowdsec_notice="+crowdSecNoticeRemoved) {
		t.Fatalf("no notice in %s", loc)
	}
	for i, routes := range srv0Loads(n0) {
		if names := routes["status.example.test"]; len(names) == 0 || names[0] != "crowdsec" {
			t.Fatalf("load %d: the widened route is %v", i, names)
		}
	}
	// Another domain: removed too.
	excludeProxy(t, f, pid)
	post(f.tenant, "/proxy-hosts/x", form("status.example.test,www.example.test", ""), pid, s.updateProxyHost)
	if skipOf() {
		t.Fatal("adding a domain kept the exclusion")
	}
	// An administrator's save with another domain keeps it.
	excludeProxy(t, f, pid)
	adminForm := form("status.example.test", "")
	adminForm.Set("crowdsec_skip", "on")
	if loc := post(f.admin, "/proxy-hosts/x", adminForm, pid, s.updateProxyHost); !skipOf() || strings.Contains(loc, "crowdsec_notice") {
		t.Fatalf("administrator's save: skip=%v location=%s", skipOf(), loc)
	}

	// --- redirection ---
	rh := models.RedirectionHost{Domains: "old.example.test", ForwardDomain: "new.example.test", ForwardHTTPCode: 301, Enabled: true, SSLEnabled: true}
	rid, err := models.CreateRedirectionHost(conn, sid, f.tenant.ID, &rh)
	if err != nil {
		t.Fatal(err)
	}
	_ = models.SetRedirectionHostCrowdSecSkip(conn, rid, true)
	rform := func(domains, target string) url.Values {
		return formFor(map[string]string{"domains": domains, "forward_domain": target, "forward_http_code": "301", "enabled": "on", "ssl_enabled": "on", "forward_scheme": "auto"})
	}
	rskip := func() bool { h, _ := models.GetRedirectionHost(conn, rid); return h.CrowdSecSkip }
	post(f.tenant, "/redirection-hosts/x", rform("old.example.test", "elsewhere.example.test"), rid, s.updateRedirectionHost)
	if !rskip() {
		t.Fatal("a redirect target change removed the exclusion")
	}
	if loc := post(f.tenant, "/redirection-hosts/x", rform("old.example.test,more.example.test", "elsewhere.example.test"), rid, s.updateRedirectionHost); rskip() || !strings.Contains(loc, crowdSecNoticeRemoved) {
		t.Fatalf("redirect domain change: skip=%v location=%s", rskip(), loc)
	}

	// --- Advanced route ---
	static := func(host string) string {
		return `{"match":[{"host":["` + host + `"]}],"handle":[{"handler":"static_response","body":"ok"}],"terminal":true}`
	}
	rr := models.RawRoute{Label: "adv", Enabled: true, JSONData: static("adv.example.test")}
	aid, err := models.CreateRawRoute(conn, sid, f.tenant.ID, &rr)
	if err != nil {
		t.Fatal(err)
	}
	_ = models.SetRawRouteCrowdSecSkip(conn, aid, true)
	aform := func(json, listen string) url.Values {
		return formFor(map[string]string{"label": "adv", "enabled": "on", "json_data": json, "listen": listen})
	}
	askip := func() bool { r, _ := models.GetRawRoute(conn, aid); return r.CrowdSecSkip }
	post(f.tenant, "/raw-routes/x", aform(static("adv.example.test"), ""), aid, s.updateRawRoute)
	if !askip() {
		t.Fatal("re-saving the same Advanced route removed the exclusion")
	}
	if loc := post(f.tenant, "/raw-routes/x", aform(static("adv2.example.test"), ""), aid, s.updateRawRoute); askip() || !strings.Contains(loc, crowdSecNoticeRemoved) {
		t.Fatalf("Advanced route JSON change: skip=%v location=%s", askip(), loc)
	}
	_ = models.SetRawRouteCrowdSecSkip(conn, aid, true)
	post(f.tenant, "/raw-routes/x", aform(static("adv2.example.test"), ":7070"), aid, s.updateRawRoute)
	if askip() {
		t.Fatal("a new listen address kept the exclusion")
	}
}

func TestNonAdminAPIScopeChangeRemovesTheExclusion(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	f.enableCrowdSec(t, "")
	conn, sid := f.conn, f.sid
	put := func(u *models.User, path string, body map[string]any, id int64, handler func(http.ResponseWriter, *http.Request)) map[string]any {
		t.Helper()
		b, _ := json.Marshal(body)
		req := asUser(httptest.NewRequest(http.MethodPut, path, strings.NewReader(string(b))), sid, u, map[string]string{"id": strconv.FormatInt(id, 10)})
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", path, rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	ph := models.ProxyHost{Domains: "api.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080, Enabled: true, SSLEnabled: true}
	pid, _ := models.CreateProxyHost(conn, sid, f.tenant.ID, &ph)
	excludeProxy(t, f, pid)
	base := map[string]any{"enabled": true, "ssl_enabled": true}
	if out := put(f.tenant, "/api/v1/proxy-hosts/x", base, pid, f.s.apiV1UpdateProxyHost); out["crowdsec_skip"] != true || out["crowdsec_exclusion_removed"] != nil {
		t.Fatalf("an unchanged API update: %v", out)
	}
	wider := map[string]any{"enabled": true, "ssl_enabled": true, "domains": "api.example.test,api2.example.test"}
	f.mu.Lock()
	n0 := len(f.loads)
	f.mu.Unlock()
	out := put(f.tenant, "/api/v1/proxy-hosts/x", wider, pid, f.s.apiV1UpdateProxyHost)
	// Every config Caddy was given, the applied save preview included, has
	// the wider host behind crowdsec.
	f.mu.Lock()
	loads := append([]string(nil), f.loads[n0:]...)
	f.mu.Unlock()
	if len(loads) < 2 {
		t.Fatalf("%d loads; want the preview and the sync", len(loads))
	}
	for i, l := range loads {
		var cfg map[string]any
		if err := json.Unmarshal([]byte(l), &cfg); err != nil {
			t.Fatal(err)
		}
		if names := routesByKey(cfg, "srv0")["api.example.test,api2.example.test"]; len(names) == 0 || names[0] != "crowdsec" {
			t.Fatalf("load %d of the API update has the wider host as %v", i, names)
		}
	}
	if p, _ := models.GetProxyHost(conn, pid); p.CrowdSecSkip || out["crowdsec_exclusion_removed"] != true || out["crowdsec_skip"] != false {
		t.Fatalf("API domain change: stored=%v answer=%v", p.CrowdSecSkip, out)
	}
	excludeProxy(t, f, pid)
	put(f.admin, "/api/v1/proxy-hosts/x", map[string]any{"enabled": true, "ssl_enabled": true, "domains": "api.example.test"}, pid, f.s.apiV1UpdateProxyHost)
	if p, _ := models.GetProxyHost(conn, pid); !p.CrowdSecSkip {
		t.Fatal("an administrator's API update removed the exclusion")
	}

	rh := models.RedirectionHost{Domains: "apir.example.test", ForwardDomain: "t.example.test", Enabled: true}
	rid, _ := models.CreateRedirectionHost(conn, sid, f.tenant.ID, &rh)
	_ = models.SetRedirectionHostCrowdSecSkip(conn, rid, true)
	out = put(f.tenant, "/api/v1/redirection-hosts/x", map[string]any{"enabled": true, "domains": "*.apir.example.test"}, rid, f.s.apiV1UpdateRedirectionHost)
	if h, _ := models.GetRedirectionHost(conn, rid); h.CrowdSecSkip || out["crowdsec_exclusion_removed"] != true {
		t.Fatalf("API redirect domain change: stored=%v answer=%v", h.CrowdSecSkip, out)
	}

	rr := models.RawRoute{Label: "apiraw", Enabled: true, JSONData: `{"match":[{"host":["apiraw.example.test"]}],"handle":[{"handler":"static_response"}]}`}
	aid, _ := models.CreateRawRoute(conn, sid, f.tenant.ID, &rr)
	_ = models.SetRawRouteCrowdSecSkip(conn, aid, true)
	out = put(f.tenant, "/api/v1/raw-routes/x", map[string]any{"enabled": true, "json_data": `{"match":[{"host":["apiraw.example.test","apiraw2.example.test"]}],"handle":[{"handler":"static_response"}]}`}, aid, f.s.apiV1UpdateRawRoute)
	if r, _ := models.GetRawRoute(conn, aid); r.CrowdSecSkip || out["crowdsec_exclusion_removed"] != true {
		t.Fatalf("API Advanced route change: stored=%v answer=%v", r.CrowdSecSkip, out)
	}
}

func TestNonAdminCloneNoticeAndFormHint(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	s, conn, sid := f.s, f.conn, f.sid
	ph := models.ProxyHost{Domains: "c.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080, Enabled: true}
	pid, _ := models.CreateProxyHost(conn, sid, f.tenant.ID, &ph)
	excludeProxy(t, f, pid)
	rh := models.RedirectionHost{Domains: "cr.example.test", ForwardDomain: "t.example.test", Enabled: true}
	rid, _ := models.CreateRedirectionHost(conn, sid, f.tenant.ID, &rh)
	_ = models.SetRedirectionHostCrowdSecSkip(conn, rid, true)
	clone := func(u *models.User, id int64, handler func(http.ResponseWriter, *http.Request)) string {
		rec := httptest.NewRecorder()
		handler(rec, asUser(postForm(t, "/x/clone", nil), sid, u, map[string]string{"id": strconv.FormatInt(id, 10)}))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("clone: %d %s", rec.Code, rec.Body.String())
		}
		return rec.Header().Get("Location")
	}
	for _, tc := range []struct {
		name    string
		id      int64
		handler func(http.ResponseWriter, *http.Request)
	}{{"proxy", pid, s.cloneProxyHost}, {"redirect", rid, s.cloneRedirectionHost}} {
		if loc := clone(f.tenant, tc.id, tc.handler); !strings.Contains(loc, "crowdsec_notice="+crowdSecNoticeNotCopied) {
			t.Errorf("%s: a non-admin's clone has no notice: %s", tc.name, loc)
		}
		if loc := clone(f.admin, tc.id, tc.handler); strings.Contains(loc, "crowdsec_notice") {
			t.Errorf("%s: an administrator's clone has a notice: %s", tc.name, loc)
		}
	}
	// The notice renders from its code only.
	page := func(u *models.User, query string) string {
		rec := httptest.NewRecorder()
		s.editProxyHost(rec, asUser(httptest.NewRequest(http.MethodGet, "/proxy-hosts/x/edit"+query, nil), sid, u, map[string]string{"id": strconv.FormatInt(pid, 10)}))
		if rec.Code != http.StatusOK {
			t.Fatalf("edit page: %d", rec.Code)
		}
		return rec.Body.String()
	}
	if body := page(f.tenant, "?crowdsec_notice="+crowdSecNoticeNotCopied); !strings.Contains(body, "data-crowdsec-notice") || !strings.Contains(body, "The copy is not: CrowdSec protects it.") {
		t.Fatal("the clone notice is not shown")
	}
	if body := page(f.tenant, "?crowdsec_notice="+crowdSecNoticeRemoved); !strings.Contains(body, "the exclusion was removed") {
		t.Fatal("the removal notice is not shown")
	}
	if body := page(f.tenant, "?crowdsec_notice=%3Cb%3Eforged"); strings.Contains(body, "data-crowdsec-notice") || strings.Contains(body, "forged") {
		t.Fatal("an unknown notice code was shown")
	}
	// The form warns a non-admin before the save; an administrator is not
	// held to it.
	if body := page(f.tenant, ""); !strings.Contains(body, "data-crowdsec-scope-hint") {
		t.Fatal("no scope warning for a non-admin on an excluded route")
	}
	if body := page(f.admin, ""); strings.Contains(body, "data-crowdsec-scope-hint") {
		t.Fatal("scope warning shown to an administrator")
	}
	if body := page(f.tenant, ""); !strings.Contains(body, "data-appsec-down-hint") || !strings.Contains(body, "shared by every account") {
		t.Fatal("the AppSec availability hint is missing")
	}
}

// --- 2. The AppSec request body is always bounded ---

func TestAppSecBodyLimitBounds(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	if err := models.SetSetting(f.conn, settingCrowdSecAPIKey, "key"); err != nil {
		t.Fatal(err)
	}
	parse := func(v string) (crowdSecConfig, error) {
		form := url.Values{"crowdsec_enabled": {"1"}, "crowdsec_api_url": {"http://crowdsec:8080/"}, "crowdsec_ticker_interval": {"15s"},
			"crowdsec_server_ids": {"1"}, "crowdsec_appsec_url": {"http://crowdsec:7422/"}, "crowdsec_appsec_max_body_kb": {v}}
		r := postForm(t, "/settings", form)
		_ = r.ParseForm()
		return crowdSecConfigFromForm(r, f.conn)
	}
	for _, bad := range []string{"0", "-1", "102401", "1048576", "lots"} {
		if _, err := parse(bad); err == nil {
			t.Errorf("body limit %q accepted", bad)
		}
	}
	// Also with AppSec off: the value is stored either way.
	noURL := url.Values{"crowdsec_enabled": {"0"}, "crowdsec_api_url": {"http://crowdsec:8080/"}, "crowdsec_ticker_interval": {"15s"},
		"crowdsec_appsec_max_body_kb": {"0"}}
	r0 := postForm(t, "/settings", noURL)
	_ = r0.ParseForm()
	if _, err := crowdSecConfigFromForm(r0, f.conn); err == nil {
		t.Error("body limit 0 accepted while AppSec is off")
	}
	for v, want := range map[string]int{"1": 1, "102400": 102400, "": defaultAppSecMaxBodyKB} {
		cfg, err := parse(v)
		if err != nil || cfg.AppSecMaxBodyKB != want {
			t.Errorf("body limit %q: %v %d", v, err, cfg.AppSecMaxBodyKB)
		}
	}
	// Stored values from before the bound are clamped, also in the config
	// a sync builds.
	f.enableCrowdSec(t, "http://crowdsec:7422/")
	for stored, want := range map[string]int{"0": defaultAppSecMaxBodyKB, "-3": defaultAppSecMaxBodyKB, "5000000": maxAppSecMaxBodyKB, "64": 64} {
		_ = models.SetSetting(f.conn, settingCrowdSecAppSecMaxBody, stored)
		if got := loadCrowdSecConfig(f.conn).AppSecMaxBodyKB; got != want {
			t.Errorf("stored %s loads as %d, want %d", stored, got, want)
		}
	}
	_ = models.SetSetting(f.conn, settingCrowdSecAppSecMaxBody, "0")
	p := models.ProxyHost{Domains: "b.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 80, Enabled: true, AppSecEnabled: true}
	if _, err := models.CreateProxyHost(f.conn, f.sid, 0, &p); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	app, _ := f.lastLoad(t)["apps"].(map[string]any)["crowdsec"].(map[string]any)
	if app["appsec_max_body_bytes"] != float64(defaultAppSecMaxBodyKB*1024) {
		t.Fatalf("a stored 0 reaches Caddy as %v", app["appsec_max_body_bytes"])
	}
}

// --- 3. An excluded /status route does not take the site's :80 redirect ---

// redirectProtection maps each host of the :80 HTTPS redirects to whether
// its redirect route starts with the crowdsec handler.
func redirectProtection(t *testing.T, cfg map[string]any) map[string]bool {
	t.Helper()
	srv, _ := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["caddyui_http"].(map[string]any)
	routes, _ := srv["routes"].([]any)
	out := map[string]bool{}
	for _, r := range routes {
		m, _ := r.(map[string]any)
		b, _ := json.Marshal(m["handle"])
		if !strings.Contains(string(b), `"status_code":308`) {
			continue
		}
		names := handlerNames(m)
		protected := len(names) > 0 && names[0] == "crowdsec"
		matches, _ := m["match"].([]any)
		for _, mm := range matches {
			hosts, _ := mm.(map[string]any)["host"].([]any)
			for _, h := range hosts {
				if prev, seen := out[h.(string)]; seen && prev != protected {
					t.Fatalf("%s is in a protected and an unprotected redirect", h)
				}
				out[h.(string)] = protected
			}
		}
	}
	return out
}

func TestExcludedRowDoesNotUnprotectTheSiteRedirect(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	f.enableCrowdSec(t, "")
	proxy := func(domains, path string, skip bool) {
		t.Helper()
		p := models.ProxyHost{Domains: domains, ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080,
			Enabled: true, SSLEnabled: true, SSLForced: true, PathMatcher: path}
		id, err := models.CreateProxyHost(f.conn, f.sid, 0, &p)
		if err != nil {
			t.Fatal(err)
		}
		if skip {
			excludeProxy(t, f, id)
		}
	}
	// The reviewer's scenario: /status excluded, the site protected, a
	// wildcard protected, all with Force SSL.
	proxy("app.example.test", "/status", true)
	proxy("app.example.test", "", false)
	proxy("*.example.test", "", false)
	// An excluded host a protected wildcard covers.
	proxy("covered.example.test", "/health", true)
	// An excluded host nothing else answers for: its redirect is excluded.
	proxy("solo.example.org", "", true)
	// An excluded redirection on a protected proxy's host name.
	rh := models.RedirectionHost{Domains: "shared.example.org", ForwardDomain: "t.example.org", Enabled: true, SSLEnabled: true, SSLForced: true}
	rid, _ := models.CreateRedirectionHost(f.conn, f.sid, 0, &rh)
	_ = models.SetRedirectionHostCrowdSecSkip(f.conn, rid, true)
	rr := models.RawRoute{Label: "shared", Enabled: true, ForceSSL: true, JSONData: `{"match":[{"host":["shared.example.org"],"path":["/api/*"]}],"handle":[{"handler":"static_response"}]}`}
	if _, err := models.CreateRawRoute(f.conn, f.sid, 0, &rr); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	got := redirectProtection(t, f.lastLoad(t))
	want := map[string]bool{
		"app.example.test": true, "*.example.test": true, "covered.example.test": true,
		"shared.example.org": true, "solo.example.org": false,
	}
	for host, protected := range want {
		p, ok := got[host]
		if !ok {
			t.Fatalf("no :80 redirect for %s (have %v)", host, got)
		}
		if p != protected {
			t.Errorf("%s: redirect protected=%v, want %v", host, p, protected)
		}
	}
}

// --- 4. The AppSec URL cannot reach a Caddy admin API ---

func TestAppSecURLShapeProblem(t *testing.T) {
	for raw, bad := range map[string]bool{
		"":                                     false,
		"http://crowdsec:7422/":                false,
		"https://appsec.internal:7422/inspect": false,
		"http://10.0.0.5:7422":                 false,
		"ftp://crowdsec:7422/":                 true,
		"http://":                              true,
		"crowdsec:7422":                        true,
		"http://169.254.169.254/":              true,
		"http://169.254.10.10:7422/":           true,
		"http://[fe80::1]:7422/":               true,
		"http://100.100.100.200/":              true,
		"http://crowdsec:7422/load":            true,
		"http://crowdsec:7422/config/apps":     true,
		"http://crowdsec:7422/LOAD":            true,
		"http://crowdsec:7422/./load":          true,
		"http://crowdsec:7422/x/../config/":    true,
		"http://crowdsec:7422/%6Coad":          true,
		"http://crowdsec:7422/adapt":           true,
		"http://crowdsec:7422/stop":            true,
		"http://crowdsec:7422/loader":          false,
	} {
		if got := appSecURLShapeProblem(raw) != ""; got != bad {
			t.Errorf("%q: refused=%v, want %v (%s)", raw, got, bad, appSecURLShapeProblem(raw))
		}
	}
}

func TestAppSecURLMayNotReachACaddyAdminAPI(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	// Before any server with an admin API on 2019 exists: Caddy's default
	// admin port on the bouncer's own loopback.
	for _, raw := range []string{"http://127.0.0.1:2019/", "http://localhost:2019/", "http://[::1]:2019/", "http://0.0.0.0:2019/"} {
		if f.s.appSecURLProblem(raw) == "" {
			t.Errorf("%s accepted with no known admin endpoint on 2019", raw)
		}
	}
	if why := f.s.appSecURLProblem("http://127.0.0.1:7422/"); why != "" {
		t.Errorf("a loopback AppSec on its own port refused: %s", why)
	}
	if _, err := models.CreateCaddyServer(f.conn, &models.CaddyServer{Name: "edge", AdminURL: "http://10.231.19.2:2019", Type: models.CaddyServerTypeManaged}); err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateCaddyServer(f.conn, &models.CaddyServer{Name: "named", AdminURL: "https://caddy-admin.internal", Type: models.CaddyServerTypeManaged}); err != nil {
		t.Fatal(err)
	}
	fakePort := f.s.caddyClient().AdminURL[strings.LastIndex(f.s.caddyClient().AdminURL, ":")+1:]
	for raw, bad := range map[string]bool{
		"http://10.231.19.2:2019/":           true,
		"http://10.231.19.2:2019/anything":   true,
		"http://[::ffff:10.231.19.2]:2019/":  true,
		"http://10.231.19.2:7422/":           false,
		"https://caddy-admin.internal/":      true,
		"https://CADDY-ADMIN.internal.:443/": true,
		"http://caddy-admin.internal:7422/":  false,
		"http://127.0.0.1:" + fakePort + "/": true,
		"http://localhost:" + fakePort + "/": true,
		"http://127.0.0.1:2019/":             true,
		"http://[::1]:2019/":                 true,
		"http://0.0.0.0:2019/":               true,
		"http://localhost:2019":              true,
		"http://127.0.0.1:7422/":             false,
		"http://crowdsec:2019/":              false,
		"http://crowdsec:7422/":              false,
		"http://169.254.169.254/latest/meta": true,
	} {
		if got := f.s.appSecURLProblem(raw) != ""; got != bad {
			t.Errorf("%q: refused=%v, want %v (%s)", raw, got, bad, f.s.appSecURLProblem(raw))
		}
	}

	// Settings refuse it and store nothing.
	form := url.Values{
		"settings_section": {"integrations"}, "fleet_integrations_present": {"1"},
		"fleet_access_log_roll_size_mb": {"100"}, "fleet_access_log_roll_keep": {"10"}, "fleet_access_log_roll_keep_days": {"90"},
		"crowdsec_api_url": {"http://crowdsec:8080/"}, "crowdsec_ticker_interval": {"15s"},
		"crowdsec_appsec_url": {"http://10.231.19.2:2019/"}, "crowdsec_appsec_max_body_kb": {"64"},
	}
	if rec := postSettingsPage(t, f.s, form); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Caddy admin API") {
		t.Fatalf("settings accepted an admin API as AppSec URL: %d %s", rec.Code, rec.Body.String())
	}
	if v, _ := models.GetSetting(f.conn, settingCrowdSecAppSecURL); v != "" {
		t.Fatalf("stored %q", v)
	}
	form.Set("crowdsec_appsec_url", "http://crowdsec:7422/")
	if rec := postSettingsPage(t, f.s, form); rec.Code >= 400 {
		t.Fatalf("a good AppSec URL was refused: %d %s", rec.Code, rec.Body.String())
	}

	// One stored before the check (or by hand) turns AppSec off in the
	// config a sync builds, rather than reaching Caddy.
	f.enableCrowdSec(t, "http://127.0.0.1:2019/load")
	p := models.ProxyHost{Domains: "u.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 80, Enabled: true, AppSecEnabled: true}
	if _, err := models.CreateProxyHost(f.conn, f.sid, 0, &p); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	cfg := f.lastLoad(t)
	b, _ := json.Marshal(cfg)
	if strings.Contains(string(b), "appsec") {
		t.Fatalf("a refused AppSec URL reached Caddy: %s", b)
	}
	if names := routesByKey(cfg, "srv0")["u.example.test"]; len(names) == 0 || names[0] != "crowdsec" {
		t.Fatalf("the route lost its crowdsec handler: %v", names)
	}
}

// Round 3: an excluded wildcard with more labels than every wildcard of
// the protected :80 redirect sorts ahead of it (a route ranks by its least
// specific name). A protected host under the excluded wildcard must keep
// crowdsec on its redirect, so the wildcard's redirect stays protected.
func TestExcludedWildcardDoesNotUnprotectAHostUnderIt(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	f.enableCrowdSec(t, "")
	proxy := func(domains string, skip bool) {
		t.Helper()
		p := models.ProxyHost{Domains: domains, ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080,
			Enabled: true, SSLEnabled: true, SSLForced: true}
		id, err := models.CreateProxyHost(f.conn, f.sid, 0, &p)
		if err != nil {
			t.Fatal(err)
		}
		if skip {
			excludeProxy(t, f, id)
		}
	}
	proxy("*.a.example.test", true)  // excluded, 4 labels
	proxy("x.a.example.test", false) // protected, under it
	proxy("*.example.test", false)   // protected wildcard with fewer labels
	proxy("*.w.example.net", true)   // excluded; a protected wildcard under it
	proxy("*.v.w.example.net", false)
	proxy("*.solo.example.org", true) // excluded, nothing protected under it
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	got := redirectProtection(t, f.lastLoad(t))
	for host, protected := range map[string]bool{
		"*.a.example.test": true, "x.a.example.test": true, "*.example.test": true,
		"*.w.example.net": true, "*.v.w.example.net": true,
		"*.solo.example.org": false,
	} {
		p, ok := got[host]
		if !ok {
			t.Fatalf("no :80 redirect for %s (have %v)", host, got)
		}
		if p != protected {
			t.Errorf("%s: redirect protected=%v, want %v", host, p, protected)
		}
	}
	hs := hostSet{"x.a.example.test": true, "*.v.w.example.net": true, "*.example.org": true}
	for d, want := range map[string]bool{
		"*.a.example.test": true, "*.w.example.net": true, "*.example.test": true,
		"*.b.example.test": false, "a.example.test": false, "y.example.org": true,
		"*.solo.example.org": false, "x.a.example.test": true,
	} {
		if got := hs.covers(d); got != want {
			t.Errorf("covers(%s) = %v, want %v", d, got, want)
		}
	}
	// The bare name is not under its wildcard (Caddy's *.a.example.test
	// does not match a.example.test).
	if (hostSet{"a.example.test": true}).covers("*.a.example.test") {
		t.Error("an apex name counted as under its wildcard")
	}
}
