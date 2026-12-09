// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #183, review round 3.

// 1. An exclusion a save removes is cleared before the route itself
// changes: when the route's update then fails, the row is protected, never
// a widened route still excluded. A trigger makes the scope update fail
// after the crowdsec_skip write has gone through.
func TestExclusionIsClearedBeforeTheRouteChanges(t *testing.T) {
	// T-1229: the tenant saves resolve their host names first. On real DNS a
	// loaded machine can miss the 2s lookup budget, and the save is refused
	// ("could not be resolved in time", 200 form / 403 API) before the
	// trigger is ever reached. Every name here answers NXDOMAIN at once.
	installDNS(t, &dnsFake{})
	f := newCrowdSecSyncFixture(t)
	f.enableCrowdSec(t, "")
	conn, sid, s := f.conn, f.sid, f.s
	for _, trig := range []string{
		`CREATE TRIGGER t183_proxy BEFORE UPDATE OF domains ON proxy_hosts WHEN NEW.domains <> OLD.domains BEGIN SELECT RAISE(ABORT, 't183 refuses the new scope'); END`,
		`CREATE TRIGGER t183_redir BEFORE UPDATE OF domains ON redirection_hosts WHEN NEW.domains <> OLD.domains BEGIN SELECT RAISE(ABORT, 't183 refuses the new scope'); END`,
		`CREATE TRIGGER t183_raw BEFORE UPDATE OF json_data ON raw_routes WHEN NEW.json_data <> OLD.json_data BEGIN SELECT RAISE(ABORT, 't183 refuses the new scope'); END`,
	} {
		if _, err := conn.Exec(trig); err != nil {
			t.Fatal(err)
		}
	}
	failed := func(rec *httptest.ResponseRecorder, what string) {
		t.Helper()
		if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "t183") {
			t.Fatalf("%s: the route update was meant to fail: %d %s", what, rec.Code, excerpt(rec.Body.String(), "t183"))
		}
	}
	newProxy := func(domain string) int64 {
		p := models.ProxyHost{Domains: domain, ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080, Enabled: true, SSLEnabled: true}
		id, err := models.CreateProxyHost(conn, sid, f.tenant.ID, &p)
		if err != nil {
			t.Fatal(err)
		}
		excludeProxy(t, f, id)
		return id
	}
	proxyState := func(id int64) (string, bool) {
		p, _ := models.GetProxyHost(conn, id)
		return p.Domains, p.CrowdSecSkip
	}
	params := func(id int64) map[string]string { return map[string]string{"id": strconv.FormatInt(id, 10)} }

	// Proxy host form.
	pid := newProxy("o1.example.test")
	form := formFor(map[string]string{"domains": "o1.example.test,wider.example.test", "forward_scheme": "http", "forward_host": "203.0.113.10",
		"forward_port": "8080", "enabled": "on", "ssl_enabled": "on"})
	rec := httptest.NewRecorder()
	s.updateProxyHost(rec, asUser(postForm(t, "/proxy-hosts/x", form), sid, f.tenant, params(pid)))
	failed(rec, "proxy form")
	if domains, skip := proxyState(pid); domains != "o1.example.test" || skip {
		t.Fatalf("proxy form: after the failed save the row is %q excluded=%v; want the old domains, protected", domains, skip)
	}

	// Proxy host API.
	pid = newProxy("o2.example.test")
	b, _ := json.Marshal(map[string]any{"enabled": true, "ssl_enabled": true, "domains": "o2.example.test,wider2.example.test"})
	req := asUser(httptest.NewRequest(http.MethodPut, "/api/v1/proxy-hosts/x", strings.NewReader(string(b))), sid, f.tenant, params(pid))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	s.apiV1UpdateProxyHost(rec, req)
	failed(rec, "proxy API")
	if domains, skip := proxyState(pid); domains != "o2.example.test" || skip {
		t.Fatalf("proxy API: after the failed save the row is %q excluded=%v", domains, skip)
	}

	// Redirection form.
	rh := models.RedirectionHost{Domains: "o3.example.test", ForwardDomain: "t.example.test", ForwardHTTPCode: 301, Enabled: true, SSLEnabled: true}
	rid, _ := models.CreateRedirectionHost(conn, sid, f.tenant.ID, &rh)
	_ = models.SetRedirectionHostCrowdSecSkip(conn, rid, true)
	rform := formFor(map[string]string{"domains": "o3.example.test,wider3.example.test", "forward_domain": "t.example.test",
		"forward_http_code": "301", "enabled": "on", "ssl_enabled": "on", "forward_scheme": "auto"})
	rec = httptest.NewRecorder()
	s.updateRedirectionHost(rec, asUser(postForm(t, "/redirection-hosts/x", rform), sid, f.tenant, params(rid)))
	failed(rec, "redirect form")
	if h, _ := models.GetRedirectionHost(conn, rid); h.Domains != "o3.example.test" || h.CrowdSecSkip {
		t.Fatalf("redirect form: after the failed save the row is %q excluded=%v", h.Domains, h.CrowdSecSkip)
	}

	// Advanced route form.
	static := func(host string) string {
		return `{"match":[{"host":["` + host + `"]}],"handle":[{"handler":"static_response","body":"ok"}],"terminal":true}`
	}
	rr := models.RawRoute{Label: "o4", Enabled: true, JSONData: static("o4.example.test")}
	aid, _ := models.CreateRawRoute(conn, sid, f.tenant.ID, &rr)
	_ = models.SetRawRouteCrowdSecSkip(conn, aid, true)
	aform := formFor(map[string]string{"label": "o4", "enabled": "on", "json_data": static("o4wider.example.test")})
	rec = httptest.NewRecorder()
	s.updateRawRoute(rec, asUser(postForm(t, "/raw-routes/x", aform), sid, f.tenant, params(aid)))
	failed(rec, "Advanced route form")
	if r, _ := models.GetRawRoute(conn, aid); !strings.Contains(r.JSONData, "o4.example.test") || r.CrowdSecSkip {
		t.Fatalf("Advanced route form: after the failed save excluded=%v json=%s", r.CrowdSecSkip, r.JSONData)
	}

	// Redirection and Advanced route API.
	apiPut := func(path string, body map[string]any, id int64, handler func(http.ResponseWriter, *http.Request)) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := asUser(httptest.NewRequest(http.MethodPut, path, strings.NewReader(string(b))), sid, f.tenant, params(id))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec
	}
	rh2 := models.RedirectionHost{Domains: "o6.example.test", ForwardDomain: "t.example.test", ForwardHTTPCode: 301, Enabled: true}
	rid2, _ := models.CreateRedirectionHost(conn, sid, f.tenant.ID, &rh2)
	_ = models.SetRedirectionHostCrowdSecSkip(conn, rid2, true)
	failed(apiPut("/api/v1/redirection-hosts/x", map[string]any{"enabled": true, "domains": "*.o6.example.test"}, rid2, s.apiV1UpdateRedirectionHost), "redirect API")
	if h, _ := models.GetRedirectionHost(conn, rid2); h.Domains != "o6.example.test" || h.CrowdSecSkip {
		t.Fatalf("redirect API: after the failed save the row is %q excluded=%v", h.Domains, h.CrowdSecSkip)
	}
	rr2 := models.RawRoute{Label: "o7", Enabled: true, JSONData: static("o7.example.test")}
	aid2, _ := models.CreateRawRoute(conn, sid, f.tenant.ID, &rr2)
	_ = models.SetRawRouteCrowdSecSkip(conn, aid2, true)
	failed(apiPut("/api/v1/raw-routes/x", map[string]any{"enabled": true, "json_data": static("o7wider.example.test")}, aid2, s.apiV1UpdateRawRoute), "Advanced route API")
	if r, _ := models.GetRawRoute(conn, aid2); !strings.Contains(r.JSONData, "o7.example.test") || r.CrowdSecSkip {
		t.Fatalf("Advanced route API: after the failed save excluded=%v json=%s", r.CrowdSecSkip, r.JSONData)
	}

	// An administrator setting an exclusion while the route's update fails
	// leaves the old route protected: the exclusion is written after it.
	p := models.ProxyHost{Domains: "o5.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080, Enabled: true, SSLEnabled: true}
	aidP, _ := models.CreateProxyHost(conn, sid, 0, &p)
	aform2 := formFor(map[string]string{"domains": "o5.example.test,o5b.example.test", "forward_scheme": "http", "forward_host": "203.0.113.10",
		"forward_port": "8080", "enabled": "on", "ssl_enabled": "on", "crowdsec_skip": "on"})
	rec = httptest.NewRecorder()
	s.updateProxyHost(rec, asUser(postForm(t, "/proxy-hosts/x", aform2), sid, f.admin, params(aidP)))
	failed(rec, "administrator's proxy form")
	if _, skip := proxyState(aidP); skip {
		t.Fatal("an administrator's failed save left the old route excluded")
	}
}

// 2 and 3. The AppSec URL: the /id admin endpoint, and numeric hosts that
// are not a standard IP address.
func TestAppSecURLRefusesIDPathAndNumericHosts(t *testing.T) {
	for raw, bad := range map[string]bool{
		"http://crowdsec:7422/id/caddyui":    true,
		"http://crowdsec:7422/ID":            true,
		"http://crowdsec:7422/identity":      false,
		"http://2130706433:2019/":            true,
		"http://2130706433/":                 true,
		"http://0177.0.0.1:7422/":            true,
		"http://127.1:7422/":                 true,
		"http://0x7f000001:7422/":            true,
		"http://0x7f.0.0.1:7422/":            true,
		"http://0X7F000001:7422/":            true,
		"http://010.0.0.5:7422/":             true,
		"http://10.0.0.5:7422/":              false,
		"http://10.0.0.5.:7422/":             false,
		"http://[::ffff:10.0.0.5]:7422/":     false,
		"http://crowdsec:7422/":              false,
		"http://7f000001.internal:7422/":     false,
		"http://deadbeef:7422/":              false,
		"http://1.2.3.4.5:7422/":             true,
		"https://appsec-2130706433.example/": false,
	} {
		if got := appSecURLShapeProblem(raw) != ""; got != bad {
			t.Errorf("%q: refused=%v, want %v (%s)", raw, got, bad, appSecURLShapeProblem(raw))
		}
	}
}

// 4. A * in a label other than the first is treated as covering.
func TestIrregularWildcardsKeepTheRedirectProtected(t *testing.T) {
	for _, tc := range []struct {
		set  hostSet
		d    string
		want bool
	}{
		{hostSet{}, "x.*.example.test", true},
		{hostSet{}, "*.*.example.test", true},
		{hostSet{}, "*", true},
		{hostSet{"x.*.example.test": true}, "unrelated.example.org", true},
		{hostSet{"*": true}, "a.example.org", true},
		{hostSet{}, "a.example.test", false},
		{hostSet{}, "*.example.test", false},
		{hostSet{"*.example.org": true}, "*.example.test", false},
	} {
		if got := tc.set.covers(tc.d); got != tc.want {
			t.Errorf("%v.covers(%s) = %v, want %v", tc.set, tc.d, got, tc.want)
		}
	}
	// Through the sync: an excluded Advanced route on x.*.example.test with
	// Force SSL keeps crowdsec on its :80 redirect.
	f := newCrowdSecSyncFixture(t)
	f.enableCrowdSec(t, "")
	rr := models.RawRoute{Label: "mid", Enabled: true, ForceSSL: true,
		JSONData: `{"match":[{"host":["x.*.example.test"]}],"handle":[{"handler":"static_response","body":"ok"}],"terminal":true}`}
	id, err := models.CreateRawRoute(f.conn, f.sid, 0, &rr)
	if err != nil {
		t.Fatal(err)
	}
	_ = models.SetRawRouteCrowdSecSkip(f.conn, id, true)
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if got := redirectProtection(t, f.lastLoad(t)); !got["x.*.example.test"] {
		t.Fatalf(":80 redirect protection = %v; x.*.example.test must stay protected", got)
	}
}

// The fleet copy clears a target's exclusion before it updates the target
// row, so a copy that fails half-way leaves the target protected.
func TestFleetCopyClearsTheExclusionBeforeTheUpdate(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	conn := f.conn
	target, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "Second", AdminURL: "http://127.0.0.1:1", Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	for _, trig := range []string{
		`CREATE TRIGGER t183_fp BEFORE UPDATE OF forward_host ON proxy_hosts WHEN NEW.forward_host = 'refused.example.test' BEGIN SELECT RAISE(ABORT, 't183'); END`,
		`CREATE TRIGGER t183_fr BEFORE UPDATE OF forward_domain ON redirection_hosts WHEN NEW.forward_domain = 'refused.example.test' BEGIN SELECT RAISE(ABORT, 't183'); END`,
		`CREATE TRIGGER t183_fa BEFORE UPDATE OF json_data ON raw_routes WHEN NEW.json_data LIKE '%refused%' BEGIN SELECT RAISE(ABORT, 't183'); END`,
	} {
		if _, err := conn.Exec(trig); err != nil {
			t.Fatal(err)
		}
	}
	p := models.ProxyHost{Domains: "fo.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080, Enabled: true, SSLEnabled: true}
	pid, _ := models.CreateProxyHost(conn, f.sid, 0, &p)
	src, _ := models.GetProxyHost(conn, pid)
	res, err := f.s.upsertFleetProxyHost(f.sid, target, *src, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = models.SetProxyHostCrowdSecSkip(conn, res.ID, true)
	src.ForwardHost = "refused.example.test"
	if _, err := f.s.upsertFleetProxyHost(f.sid, target, *src, 0); err == nil || !strings.Contains(err.Error(), "t183") {
		t.Fatalf("proxy copy: err=%v; the target update was meant to fail", err)
	}
	if got, _ := models.GetProxyHost(conn, res.ID); got.CrowdSecSkip || got.ForwardHost != "203.0.113.10" {
		t.Fatalf("proxy copy: target excluded=%v forward=%s after the failed copy", got.CrowdSecSkip, got.ForwardHost)
	}

	rh := models.RedirectionHost{Domains: "fr.example.test", ForwardDomain: "t.example.test", Enabled: true}
	rid, _ := models.CreateRedirectionHost(conn, f.sid, 0, &rh)
	srh, _ := models.GetRedirectionHost(conn, rid)
	rres, err := f.s.upsertFleetRedirectionHost(f.sid, target, *srh, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = models.SetRedirectionHostCrowdSecSkip(conn, rres.ID, true)
	srh.ForwardDomain = "refused.example.test"
	if _, err := f.s.upsertFleetRedirectionHost(f.sid, target, *srh, 0); err == nil {
		t.Fatal("redirect copy: the target update was meant to fail")
	}
	if got, _ := models.GetRedirectionHost(conn, rres.ID); got.CrowdSecSkip {
		t.Fatal("redirect copy: the target is still excluded after the failed copy")
	}

	rr := models.RawRoute{Label: "fa", Enabled: true, JSONData: `{"match":[{"host":["fa.example.test"]}],"handle":[{"handler":"static_response","body":"a"}]}`}
	aid, _ := models.CreateRawRoute(conn, f.sid, 0, &rr)
	srr, _ := models.GetRawRoute(conn, aid)
	ares, err := f.s.upsertFleetRawRoute(f.sid, target, *srr, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = models.SetRawRouteCrowdSecSkip(conn, ares.ID, true)
	srr.JSONData = `{"match":[{"host":["fa.example.test"]}],"handle":[{"handler":"static_response","body":"refused"}]}`
	if _, err := f.s.upsertFleetRawRoute(f.sid, target, *srr, 0); err == nil {
		t.Fatal("Advanced route copy: the target update was meant to fail")
	}
	if got, _ := models.GetRawRoute(conn, ares.ID); got.CrowdSecSkip {
		t.Fatal("Advanced route copy: the target is still excluded after the failed copy")
	}
}
