// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #183: per-route CrowdSec IP blocking opt-out and AppSec opt-in.

// handlerNames lists the handler of each entry of a route's handle, with
// "crowdsec" also for the excluded-paths subroute that wraps it.
func handlerNames(route map[string]any) []string {
	var out []string
	handles, _ := route["handle"].([]any)
	for _, h := range handles {
		m, _ := h.(map[string]any)
		name, _ := m["handler"].(string)
		if name == "subroute" {
			if b, _ := json.Marshal(m); strings.Contains(string(b), `"handler":"crowdsec"`) {
				name = "subroute(crowdsec)"
			}
		}
		out = append(out, name)
	}
	return out
}

func testRoute(host, last string) map[string]any {
	return map[string]any{
		"match":    []any{map[string]any{"host": []any{host}}},
		"handle":   []any{map[string]any{"handler": last}},
		"terminal": true,
	}
}

func TestProtectRoutesWithCrowdSecPerRouteChoices(t *testing.T) {
	on := crowdSecConfig{Enabled: true, APIKey: "k", ServerIDs: map[int64]bool{1: true}}
	withAppSec := on
	withAppSec.AppSecURL = "http://crowdsec:7422/"
	excludedHost := withAppSec
	excludedHost.ExcludedHosts = map[string]bool{"x.example.test": true}
	excludedPaths := withAppSec
	excludedPaths.ExcludedPaths = []string{"/health*"}
	off := withAppSec
	off.Enabled = false

	cases := []struct {
		name   string
		crowd  crowdSecConfig
		host   string
		policy crowdSecRoutePolicy
		noted  bool
		want   []string
	}{
		{"crowdsec off, both chosen", off, "a.example.test", crowdSecRoutePolicy{Skip: true, AppSec: true}, true, []string{"reverse_proxy"}},
		{"default", withAppSec, "a.example.test", crowdSecRoutePolicy{}, true, []string{"crowdsec", "reverse_proxy"}},
		{"skip", withAppSec, "a.example.test", crowdSecRoutePolicy{Skip: true}, true, []string{"reverse_proxy"}},
		{"appsec", withAppSec, "a.example.test", crowdSecRoutePolicy{AppSec: true}, true, []string{"crowdsec", "appsec", "reverse_proxy"}},
		{"appsec without an AppSec URL", on, "a.example.test", crowdSecRoutePolicy{AppSec: true}, true, []string{"crowdsec", "reverse_proxy"}},
		{"skip and appsec", withAppSec, "a.example.test", crowdSecRoutePolicy{Skip: true, AppSec: true}, true, []string{"appsec", "reverse_proxy"}},
		{"excluded host", excludedHost, "x.example.test", crowdSecRoutePolicy{}, true, []string{"reverse_proxy"}},
		{"excluded host, appsec", excludedHost, "x.example.test", crowdSecRoutePolicy{AppSec: true}, true, []string{"appsec", "reverse_proxy"}},
		{"excluded paths, appsec", excludedPaths, "a.example.test", crowdSecRoutePolicy{AppSec: true}, true, []string{"subroute(crowdsec)", "appsec", "reverse_proxy"}},
		{"excluded paths, skip", excludedPaths, "a.example.test", crowdSecRoutePolicy{Skip: true}, true, []string{"reverse_proxy"}},
		// Not built for a row with choices (a fallback, a certificate
		// route, or no guard at all): the server's policy, as before.
		{"not noted", withAppSec, "a.example.test", crowdSecRoutePolicy{Skip: true, AppSec: true}, false, []string{"crowdsec", "reverse_proxy"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := (&Server{}).newTenantGuard(false)
			route := testRoute(tc.host, "reverse_proxy")
			if tc.noted {
				g.noteCrowdSecPolicy(route, tc.policy)
			}
			out := protectRoutesWithCrowdSec([]any{route}, tc.crowd, 1, g)
			if got := handlerNames(out[0].(map[string]any)); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("handlers = %v, want %v", got, tc.want)
			}
			// Another server CrowdSec is not enabled for: untouched.
			other := testRoute(tc.host, "reverse_proxy")
			g.noteCrowdSecPolicy(other, tc.policy)
			if got := handlerNames(protectRoutesWithCrowdSec([]any{other}, tc.crowd, 2, g)[0].(map[string]any)); !reflect.DeepEqual(got, []string{"reverse_proxy"}) {
				t.Fatalf("server 2 handlers = %v", got)
			}
		})
	}
	// A nil guard (the pre-#183 call) wraps every route as before.
	route := testRoute("a.example.test", "reverse_proxy")
	if got := handlerNames(protectRoutesWithCrowdSec([]any{route}, withAppSec, 1, nil)[0].(map[string]any)); !reflect.DeepEqual(got, []string{"crowdsec", "reverse_proxy"}) {
		t.Fatalf("nil guard: %v", got)
	}
}

// The choices follow the route object CaddyUI built for the row, never its
// JSON: an identical route (a non-admin's Advanced route copying an
// excluded one, markers included) is protected.
func TestCrowdSecChoicesAreNotReadFromRouteJSON(t *testing.T) {
	crowd := crowdSecConfig{Enabled: true, APIKey: "k", ServerIDs: map[int64]bool{1: true}, AppSecURL: "http://crowdsec:7422/"}
	g := (&Server{}).newTenantGuard(false)
	skipped := testRoute("a.example.test", "reverse_proxy")
	g.noteCrowdSecPolicy(skipped, crowdSecRoutePolicy{Skip: true})
	twin, err := jsonRoundTrip(skipped)
	if err != nil {
		t.Fatal(err)
	}
	forged := testRoute("a.example.test", "reverse_proxy")
	forged["@id"] = "crowdsec_skip"
	forged["crowdsec_skip"] = true
	forged["CrowdSecSkip"] = true
	out := protectRoutesWithCrowdSec([]any{skipped, twin, forged}, crowd, 1, g)
	if got := handlerNames(out[0].(map[string]any)); !reflect.DeepEqual(got, []string{"reverse_proxy"}) {
		t.Fatalf("noted route: %v", got)
	}
	for i, r := range out[1:] {
		if got := handlerNames(r.(map[string]any)); !reflect.DeepEqual(got, []string{"crowdsec", "reverse_proxy"}) {
			t.Fatalf("route %d with the same JSON is not protected: %v", i+1, got)
		}
	}
	// A reset (a new run of an isolation pass) forgets every choice.
	g.resetOutputs()
	if p := g.crowdSecPolicyOf(skipped); !p.isDefault() {
		t.Fatalf("after reset: %+v", p)
	}
}

func TestCrowdSecAppWithAndWithoutAppSec(t *testing.T) {
	base := crowdSecConfig{Enabled: true, APIURL: "http://crowdsec:8080/", APIKey: "k", Ticker: "15s", Streaming: true, ServerIDs: map[int64]bool{1: true}, AppSecMaxBodyKB: defaultAppSecMaxBodyKB}
	// No AppSec URL: the app is exactly what earlier releases pushed.
	want := map[string]any{"api_url": "http://crowdsec:8080/", "api_key": "k", "ticker_interval": "15s", "enable_streaming": true, "enable_hard_fails": false}
	if got := base.app(); !reflect.DeepEqual(got, want) {
		t.Fatalf("app without AppSec = %v, want %v", got, want)
	}
	withAppSec := base
	withAppSec.AppSecURL = "http://crowdsec:7422/"
	app := withAppSec.app()
	if app["appsec_url"] != "http://crowdsec:7422/" || app["appsec_max_body_bytes"] != 10240*1024 {
		t.Fatalf("app = %v", app)
	}
	if _, ok := app["appsec_timeout"]; ok {
		t.Fatal("appsec_timeout set without a timeout")
	}
	if _, ok := app["appsec_fail_open"]; ok {
		t.Fatal("appsec_fail_open set while off")
	}
	// Round 2: the limit is always sent, within 1 KiB..100 MiB, so the
	// bouncer never reads whole bodies; a stored 0 or an over-limit value
	// is clamped.
	withAppSec.AppSecMaxBodyKB, withAppSec.AppSecTimeout, withAppSec.AppSecFailOpen = 0, "3s", true
	app = withAppSec.app()
	if app["appsec_max_body_bytes"] != defaultAppSecMaxBodyKB*1024 {
		t.Fatalf("a 0 body limit = %v, want the default", app["appsec_max_body_bytes"])
	}
	if app["appsec_timeout"] != "3s" || app["appsec_fail_open"] != true {
		t.Fatalf("app = %v", app)
	}
	withAppSec.AppSecMaxBodyKB = 1 << 20
	if got := withAppSec.app()["appsec_max_body_bytes"]; got != 102400*1024 {
		t.Fatalf("a 1 GiB body limit = %v, want 100 MiB", got)
	}
	for _, bad := range []crowdSecConfig{
		func() crowdSecConfig { c := base; c.AppSecURL = "crowdsec:7422"; return c }(),
		func() crowdSecConfig { c := base; c.AppSecURL = "ftp://crowdsec:7422"; return c }(),
		func() crowdSecConfig { c := base; c.AppSecURL = "http://"; return c }(),
		func() crowdSecConfig {
			c := base
			c.AppSecURL = "http://crowdsec:7422/"
			c.AppSecTimeout = "0s"
			return c
		}(),
		func() crowdSecConfig {
			c := base
			c.AppSecURL = "http://crowdsec:7422/"
			c.AppSecTimeout = "soon"
			return c
		}(),
		func() crowdSecConfig {
			c := base
			c.AppSecURL = "http://crowdsec:7422/"
			c.AppSecMaxBodyKB = -1
			return c
		}(),
		func() crowdSecConfig {
			c := base
			c.AppSecURL = "http://crowdsec:7422/"
			c.AppSecMaxBodyKB = 0
			return c
		}(),
		func() crowdSecConfig {
			c := base
			c.AppSecURL = "http://crowdsec:7422/"
			c.AppSecMaxBodyKB = maxAppSecMaxBodyKB + 1
			return c
		}(),
	} {
		if err := validateCrowdSecConfig(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	ok := base
	ok.AppSecURL, ok.AppSecTimeout = "https://appsec.internal:7422/", "1500ms"
	if err := validateCrowdSecConfig(ok); err != nil {
		t.Fatal(err)
	}
}

func TestCrowdSecAppSecSettingsRoundTrip(t *testing.T) {
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	// An install that never saw the AppSec settings.
	cfg := loadCrowdSecConfig(conn)
	if cfg.AppSecURL != "" || cfg.AppSecMaxBodyKB != defaultAppSecMaxBodyKB || cfg.AppSecTimeout != "" || cfg.AppSecFailOpen {
		t.Fatalf("defaults = %+v", cfg)
	}
	if err := models.SetSetting(conn, settingCrowdSecAPIKey, "key"); err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"crowdsec_enabled": {"0", "1"}, "crowdsec_api_url": {"http://crowdsec:8080/"}, "crowdsec_ticker_interval": {"15s"},
		"crowdsec_server_ids": {"1"}, "crowdsec_appsec_url": {" http://crowdsec:7422/ "}, "crowdsec_appsec_max_body_kb": {"64"},
		"crowdsec_appsec_timeout": {"3s"}, "crowdsec_appsec_fail_open": {"0", "1"},
	}
	r := postForm(t, "/settings", form)
	_ = r.ParseForm()
	got, err := crowdSecConfigFromForm(r, conn)
	if err != nil {
		t.Fatal(err)
	}
	if got.AppSecURL != "http://crowdsec:7422/" || got.AppSecMaxBodyKB != 64 || got.AppSecTimeout != "3s" || !got.AppSecFailOpen {
		t.Fatalf("form = %+v", got)
	}
	for k, v := range fleetIntegrationSettings(loadFleetAccessLogConfig(conn), got, loadPrometheusMetricsConfig(conn), "") {
		if err := models.SetSetting(conn, k, v); err != nil {
			t.Fatal(err)
		}
	}
	back := loadCrowdSecConfig(conn)
	if back.AppSecURL != got.AppSecURL || back.AppSecMaxBodyKB != 64 || back.AppSecTimeout != "3s" || !back.AppSecFailOpen {
		t.Fatalf("stored = %+v", back)
	}
	if crowdSecConfigFingerprint(back) != crowdSecConfigFingerprint(got) {
		t.Fatal("a saved config reads back with another fingerprint: every save would re-run the module check")
	}
	form.Set("crowdsec_appsec_max_body_kb", "-5")
	r = postForm(t, "/settings", form)
	_ = r.ParseForm()
	if _, err := crowdSecConfigFromForm(r, conn); err == nil {
		t.Fatal("a negative body limit was accepted")
	}
}

// crowdSecSyncFixture is a fake Caddy admin API that accepts everything and
// keeps the configs loaded into it.
type crowdSecSyncFixture struct {
	s        *Server
	conn     *sql.DB
	sid      int64
	admin    *models.User
	tenant   *models.User
	mu       sync.Mutex
	loads    []string
	adapts   []string
	adaptErr string
}

func newCrowdSecSyncFixture(t *testing.T) *crowdSecSyncFixture {
	t.Helper()
	f := &crowdSecSyncFixture{}
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.URL.Path == "/adapt":
			f.adapts = append(f.adapts, string(b))
			if f.adaptErr != "" && strings.Contains(string(b), "appsec_url") {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": f.adaptErr})
				return
			}
			_, _ = io.WriteString(w, `{"result":{}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/config/":
			if n := len(f.loads); n > 0 {
				_, _ = io.WriteString(w, f.loads[n-1])
				return
			}
			_, _ = io.WriteString(w, `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[]}}}}}`)
		case r.Method == http.MethodGet:
			_, _ = io.WriteString(w, "null")
		case r.URL.Path == "/load":
			f.loads = append(f.loads, string(b))
			_, _ = io.WriteString(w, "{}")
		default:
			_, _ = io.WriteString(w, "{}")
		}
	}))
	t.Cleanup(fake.Close)
	t.Cleanup(func() {
		guardedProbeMu.Lock()
		delete(guardedProbeCache, fake.URL)
		delete(guardedProbeOdd, fake.URL)
		guardedProbeMu.Unlock()
	})
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	f.conn = conn
	if f.sid, err = models.CreateCaddyServer(conn, &models.CaddyServer{Name: "Primary", AdminURL: fake.URL, Type: models.CaddyServerTypeManaged}); err != nil {
		t.Fatal(err)
	}
	adminID, err := models.CreateUser(conn, "admin@example.test", "x", "Admin", models.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	tenantID, err := models.CreateUser(conn, "tenant@example.test", "x", "Tenant", models.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	f.admin = &models.User{ID: adminID, Email: "admin@example.test", Role: models.RoleAdmin, IsAdmin: true}
	f.tenant = &models.User{ID: tenantID, Email: "tenant@example.test", Role: models.RoleUser}
	f.s = newRenderingTestServer(t, conn)
	f.s.Caddy = caddy.New(fake.URL, "", "")
	t.Cleanup(f.s.stopGuardedRetries)
	return f
}

func (f *crowdSecSyncFixture) enableCrowdSec(t *testing.T, appSecURL string) {
	t.Helper()
	for k, v := range map[string]string{
		settingCrowdSecEnabled:   "1",
		settingCrowdSecAPIKey:    "bouncer-key",
		settingCrowdSecServerIDs: strconv.FormatInt(f.sid, 10),
		settingCrowdSecAppSecURL: appSecURL,
	} {
		if err := models.SetSetting(f.conn, k, v); err != nil {
			t.Fatal(err)
		}
	}
}

func (f *crowdSecSyncFixture) lastLoad(t *testing.T) map[string]any {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.loads) == 0 {
		t.Fatal("nothing was loaded into Caddy")
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(f.loads[len(f.loads)-1]), &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// routesByKey indexes a server's routes by "host" or "host path".
func routesByKey(cfg map[string]any, server string) map[string][]string {
	out := map[string][]string{}
	srv, _ := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[server].(map[string]any)
	routes, _ := srv["routes"].([]any)
	for _, r := range routes {
		m, _ := r.(map[string]any)
		matches, _ := m["match"].([]any)
		if len(matches) == 0 {
			continue
		}
		mm, _ := matches[0].(map[string]any)
		hosts, _ := mm["host"].([]any)
		if len(hosts) == 0 {
			continue
		}
		key := ""
		for i, h := range hosts {
			if i > 0 {
				key += ","
			}
			key += h.(string)
		}
		if paths, ok := mm["path"].([]any); ok && len(paths) > 0 {
			key += " " + paths[0].(string)
		}
		out[key] = handlerNames(m)
	}
	return out
}

func firstLast(names []string) (string, string) {
	if len(names) == 0 {
		return "", ""
	}
	return names[0], names[len(names)-1]
}

// The whole sync, every row kind and owner: the generated JSON for each
// combination of the two choices.
func TestSyncAppliesPerRouteCrowdSecChoices(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	f.enableCrowdSec(t, "http://crowdsec:7422/")
	conn, sid := f.conn, f.sid
	proxy := func(owner int64, domains, path string, skip, appsec, forced bool) {
		t.Helper()
		p := models.ProxyHost{Domains: domains, ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080,
			Enabled: true, SSLEnabled: true, SSLForced: forced, PathMatcher: path, AppSecEnabled: appsec}
		id, err := models.CreateProxyHost(conn, sid, owner, &p)
		if err != nil {
			t.Fatal(err)
		}
		if skip {
			if err := models.SetProxyHostCrowdSecSkip(conn, id, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	proxy(0, "default.example.test", "", false, false, false)
	proxy(0, "skip.example.test", "", true, false, false)
	proxy(0, "appsec.example.test", "", false, true, false)
	proxy(0, "both.example.test", "", true, true, false)
	// Two routes of one host name, told apart by path (the mockups).
	proxy(0, "app.example.test", "/status", true, false, false)
	proxy(0, "app.example.test", "/admin", false, true, false)
	// Force SSL: the :80 redirect follows the row's choice.
	proxy(0, "forced.example.test", "", false, false, true)
	proxy(0, "forced-skip.example.test", "", true, false, true)
	// A non-admin's host an administrator excluded, with AppSec on.
	proxy(f.tenant.ID, "tenant-skip.example.test", "", true, true, false)
	proxy(f.tenant.ID, "tenant.example.test", "", false, false, false)

	for _, rd := range []struct {
		domains      string
		skip, appsec bool
	}{{"redir.example.test", false, false}, {"redir-skip.example.test", true, false}, {"redir-appsec.example.test", false, true}} {
		h := models.RedirectionHost{Domains: rd.domains, ForwardDomain: "target.example.test", ForwardHTTPCode: 301, Enabled: true, SSLEnabled: true, AppSecEnabled: rd.appsec}
		id, err := models.CreateRedirectionHost(conn, sid, 0, &h)
		if err != nil {
			t.Fatal(err)
		}
		if rd.skip {
			if err := models.SetRedirectionHostCrowdSecSkip(conn, id, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	raw := func(owner int64, label, json string, listen string, skip, appsec bool) {
		t.Helper()
		rr := models.RawRoute{Label: label, JSONData: json, Enabled: true, Listen: listen, AppSecEnabled: appsec}
		id, err := models.CreateRawRoute(conn, sid, owner, &rr)
		if err != nil {
			t.Fatal(err)
		}
		if skip {
			if err := models.SetRawRouteCrowdSecSkip(conn, id, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	static := func(host string) string {
		return `{"match":[{"host":["` + host + `"]}],"handle":[{"handler":"static_response","body":"ok"}],"terminal":true}`
	}
	raw(0, "raw skip", "["+static("raw-skip.example.test")+","+static("raw-skip2.example.test")+"]", "", true, false)
	raw(0, "raw appsec", static("raw-appsec.example.test"), "", false, true)
	raw(0, "listen skip", static("listen-skip.example.test"), `[":7070"]`, true, false)
	raw(0, "listen", static("listen.example.test"), `[":7071"]`, false, true)
	// Non-admins' Advanced routes: one like any other, and one that writes
	// its own crowdsec handler (allowed before #183 and still: it only adds
	// a check). Neither can take the guard CaddyUI puts in front away.
	raw(f.tenant.ID, "tenant raw", static("tenant-raw.example.test"), "", false, false)
	// One an administrator excluded, with AppSec on (the owner's choice).
	raw(f.tenant.ID, "tenant raw choices", static("tenant-raw-appsec.example.test"), "", true, true)
	raw(f.tenant.ID, "own handler", `{"match":[{"host":["own.example.test"]}],"handle":[{"handler":"crowdsec"},{"handler":"static_response","body":"ok"}],"terminal":true}`, "", false, false)

	for run := 0; run < 2; run++ { // the second sync must build the same
		if err := f.s.syncCaddy(sid, false); err != nil {
			t.Fatal(err)
		}
		cfg := f.lastLoad(t)
		app, _ := cfg["apps"].(map[string]any)["crowdsec"].(map[string]any)
		if app["appsec_url"] != "http://crowdsec:7422/" || app["appsec_max_body_bytes"] != float64(10240*1024) {
			t.Fatalf("crowdsec app = %v", app)
		}
		srv0 := routesByKey(cfg, "srv0")
		want := map[string][2]string{ // first handler, last handler
			"default.example.test":      {"crowdsec", "reverse_proxy"},
			"skip.example.test":         {"reverse_proxy", "reverse_proxy"},
			"appsec.example.test":       {"crowdsec", "reverse_proxy"},
			"both.example.test":         {"appsec", "reverse_proxy"},
			"app.example.test /status":  {"reverse_proxy", "reverse_proxy"},
			"app.example.test /admin":   {"crowdsec", "reverse_proxy"},
			"forced.example.test":       {"crowdsec", "reverse_proxy"},
			"forced-skip.example.test":  {"reverse_proxy", "reverse_proxy"},
			"tenant.example.test":       {"crowdsec", "reverse_proxy"},
			"redir.example.test":        {"crowdsec", "static_response"},
			"redir-skip.example.test":   {"static_response", "static_response"},
			"redir-appsec.example.test": {"crowdsec", "static_response"},
			"raw-skip.example.test":     {"static_response", "static_response"},
			"raw-skip2.example.test":    {"static_response", "static_response"},
			"raw-appsec.example.test":   {"crowdsec", "static_response"},
			"tenant-raw.example.test":   {"crowdsec", "static_response"},
			// Administrator-excluded non-admin Advanced route with AppSec.
			"tenant-raw-appsec.example.test": {"appsec", "static_response"},
		}
		for key, w := range want {
			names, ok := srv0[key]
			if !ok {
				t.Fatalf("run %d: no srv0 route for %s (have %v)", run, key, srv0)
			}
			first, last := firstLast(names)
			if first != w[0] || last != w[1] {
				t.Errorf("run %d: %s handlers = %v, want first %s and last %s", run, key, names, w[0], w[1])
			}
			hasAppSec := strings.Contains(strings.Join(names, ","), "appsec")
			wantAppSec := strings.Contains(key, "appsec") || key == "both.example.test" || key == "app.example.test /admin"
			if hasAppSec != wantAppSec {
				t.Errorf("run %d: %s handlers = %v, appsec present %v, want %v", run, key, names, hasAppSec, wantAppSec)
			}
			if wantAppSec {
				// After crowdsec (when there is one), before everything else.
				i := 0
				if names[0] == "crowdsec" {
					i = 1
				}
				if names[i] != "appsec" {
					t.Errorf("run %d: %s: appsec at the wrong place: %v", run, key, names)
				}
			}
			if strings.Count(strings.Join(names, ","), "crowdsec") > 1 {
				t.Errorf("run %d: %s: crowdsec twice: %v", run, key, names)
			}
		}
		if names := srv0["own.example.test"]; !reflect.DeepEqual(names, []string{"crowdsec", "crowdsec", "static_response"}) {
			t.Errorf("run %d: tenant route with its own crowdsec handler = %v", run, names)
		}
		// The tenant's excluded host: an administrator set it, so it holds.
		var tenantSkip []string
		for k, v := range srv0 {
			if k == "tenant-skip.example.test" {
				tenantSkip = v
			}
		}
		if len(tenantSkip) == 0 || tenantSkip[0] != "appsec" || strings.Contains(strings.Join(tenantSkip, ","), "crowdsec") {
			t.Errorf("run %d: tenant-skip handlers = %v, want appsec first and no crowdsec", run, tenantSkip)
		}
		// :80: the Force SSL redirect of an excluded row is a route of its
		// own without crowdsec; the other one keeps it.
		http80 := routesByKey(cfg, "caddyui_http")
		if names := http80["forced.example.test"]; len(names) != 2 || names[0] != "crowdsec" {
			t.Errorf("run %d: :80 redirect of forced.example.test = %v", run, names)
		}
		if names := http80["forced-skip.example.test"]; len(names) != 1 || names[0] != "static_response" {
			t.Errorf("run %d: :80 redirect of forced-skip.example.test = %v", run, names)
		}
		if names := http80["skip.example.test"]; len(names) == 0 || names[0] == "crowdsec" {
			t.Errorf("run %d: :80 route of skip.example.test = %v", run, names)
		}
		// Advanced routes on their own listener.
		if names := routesByKey(cfg, "caddyui_listen_7070")["listen-skip.example.test"]; !reflect.DeepEqual(names, []string{"static_response"}) {
			t.Errorf("run %d: listen-skip = %v", run, names)
		}
		if names := routesByKey(cfg, "caddyui_listen_7071")["listen.example.test"]; !reflect.DeepEqual(names, []string{"crowdsec", "appsec", "static_response"}) {
			t.Errorf("run %d: listen = %v", run, names)
		}
	}
}

// Existing installs: with no row choosing anything and no AppSec URL, the
// generated config is exactly what the pre-#183 wrapping (no guard) builds.
func TestCrowdSecDefaultsBuildTheSameConfigAsBefore(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	f.enableCrowdSec(t, "")
	for i, d := range []string{"a.example.test", "b.example.test"} {
		p := models.ProxyHost{Domains: d, ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080, Enabled: true, SSLEnabled: true, SSLForced: i == 0}
		if _, err := models.CreateProxyHost(f.conn, f.sid, 0, &p); err != nil {
			t.Fatal(err)
		}
	}
	h := models.RedirectionHost{Domains: "r.example.test", ForwardDomain: "t.example.test", Enabled: true, SSLEnabled: true, SSLForced: true}
	if _, err := models.CreateRedirectionHost(f.conn, f.sid, 0, &h); err != nil {
		t.Fatal(err)
	}
	rr := models.RawRoute{Label: "x", Enabled: true, JSONData: `{"match":[{"host":["x.example.test"]}],"handle":[{"handler":"static_response"}]}`}
	if _, err := models.CreateRawRoute(f.conn, f.sid, f.tenant.ID, &rr); err != nil {
		t.Fatal(err)
	}
	proxies, _ := models.ListProxyHosts(f.conn, f.sid, 0, true, nil)
	redirs, _ := models.ListRedirectionHosts(f.conn, f.sid, 0, true, nil)
	raws, _ := models.ListRawRoutes(f.conn, f.sid, 0, true, nil)
	crowd := loadCrowdSecConfig(f.conn)
	build := func(withGuard bool) string {
		g := f.s.newTenantGuard(false)
		routes := f.s.withFallbackRoute(sortRoutesBySpecificity(f.s.buildMergedRoutesG(g, proxies, redirs, httpsRawRoutes(raws))))
		httpRoutes := f.s.buildHTTPRoutesG(g, proxies, redirs, raws)
		pass := g
		if !withGuard {
			pass = nil
		}
		b, _ := json.Marshal([]any{protectRoutesWithCrowdSec(routes, crowd, f.sid, pass), protectRoutesWithCrowdSec(httpRoutes, crowd, f.sid, pass)})
		return string(b)
	}
	with, without := build(true), build(false)
	if with != without {
		t.Fatalf("default rows build another config than before:\nnow:    %s\nbefore: %s", with, without)
	}
	if strings.Contains(with, "appsec") {
		t.Fatal("appsec handler without any row opting in")
	}
	if n := strings.Count(with, `"host":["a.example.test"]`); n != 1 {
		t.Fatalf("the :80 redirect is split or missing (%d routes name the forced host)", n)
	}
	app := crowd.app()
	if len(app) != 5 {
		t.Fatalf("crowdsec app has %d keys, want the 5 it had before: %v", len(app), app)
	}
}

func formFor(values map[string]string) url.Values {
	v := url.Values{}
	for k, val := range values {
		v.Set(k, val)
	}
	return v
}

// Only an administrator sets "Exclude this route from CrowdSec IP blocking"; every account
// sets AppSec. Enforced by the server, on create and update, for all
// three forms.
func TestCrowdSecSkipIsAdministratorsOnly(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	f.enableCrowdSec(t, "http://crowdsec:7422/")
	s, conn, sid := f.s, f.conn, f.sid
	post := func(u *models.User, path string, values url.Values, id int64, handler func(http.ResponseWriter, *http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		var params map[string]string
		if id != 0 {
			params = map[string]string{"id": strconv.FormatInt(id, 10)}
		}
		rec := httptest.NewRecorder()
		handler(rec, asUser(postForm(t, path, values), sid, u, params))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: status %d: %s", path, rec.Code, rec.Body.String())
		}
		return rec
	}

	// --- proxy hosts ---
	proxyForm := func(domain string, extra map[string]string) url.Values {
		v := formFor(map[string]string{"domains": domain, "forward_scheme": "http", "forward_host": "203.0.113.10", "forward_port": "8080", "enabled": "on", "ssl_enabled": "on"})
		for k, val := range extra {
			v.Set(k, val)
		}
		return v
	}
	proxyID := func(domain string) int64 {
		t.Helper()
		hosts, _ := models.ListProxyHosts(conn, sid, 0, true, nil)
		for _, h := range hosts {
			if h.Domains == domain {
				return h.ID
			}
		}
		t.Fatalf("no proxy host %s", domain)
		return 0
	}
	getProxy := func(id int64) *models.ProxyHost {
		p, err := models.GetProxyHost(conn, id)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Every config Caddy is given for a host (the save preview is an
	// applied /load, T-0965, as well as the sync) keeps its crowdsec
	// handler while a non-admin is the one asking to exclude it.
	protectedInEveryLoad := func(host string, from int) {
		t.Helper()
		f.mu.Lock()
		loads := append([]string(nil), f.loads[from:]...)
		f.mu.Unlock()
		if len(loads) == 0 {
			t.Fatalf("%s: nothing was loaded", host)
		}
		for i, l := range loads {
			var cfg map[string]any
			if err := json.Unmarshal([]byte(l), &cfg); err != nil {
				t.Fatal(err)
			}
			names, ok := routesByKey(cfg, "srv0")[host]
			if !ok || len(names) == 0 || names[0] != "crowdsec" {
				t.Fatalf("%s: load %d (of %d) has handlers %v; a non-admin's request excluded the route", host, i+1, len(loads), names)
			}
		}
	}
	loadsBefore := func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.loads)
	}
	n0 := loadsBefore()
	post(f.tenant, "/proxy-hosts", proxyForm("t1.example.test", map[string]string{"crowdsec_skip": "on", "appsec_enabled": "on"}), 0, s.createProxyHost)
	protectedInEveryLoad("t1.example.test", n0)
	tid := proxyID("t1.example.test")
	if p := getProxy(tid); p.CrowdSecSkip || !p.AppSecEnabled {
		t.Fatalf("tenant create: skip=%v appsec=%v, want false true", p.CrowdSecSkip, p.AppSecEnabled)
	}
	n0 = loadsBefore()
	post(f.tenant, "/proxy-hosts/x", proxyForm("t1.example.test", map[string]string{"crowdsec_skip": "on"}), tid, s.updateProxyHost)
	protectedInEveryLoad("t1.example.test", n0)
	if p := getProxy(tid); p.CrowdSecSkip || p.AppSecEnabled {
		t.Fatalf("tenant update: skip=%v appsec=%v, want false false", p.CrowdSecSkip, p.AppSecEnabled)
	}
	// An administrator excludes the tenant's host; the tenant's next save
	// (the box is disabled, so not submitted) keeps it.
	post(f.admin, "/proxy-hosts/x", proxyForm("t1.example.test", map[string]string{"crowdsec_skip": "on"}), tid, s.updateProxyHost)
	if !getProxy(tid).CrowdSecSkip {
		t.Fatal("administrator could not exclude the host")
	}
	post(f.tenant, "/proxy-hosts/x", proxyForm("t1.example.test", nil), tid, s.updateProxyHost)
	if !getProxy(tid).CrowdSecSkip {
		t.Fatal("a tenant save cleared the administrator's choice")
	}
	post(f.admin, "/proxy-hosts/x", proxyForm("t1.example.test", nil), tid, s.updateProxyHost)
	if getProxy(tid).CrowdSecSkip {
		t.Fatal("administrator could not clear the choice")
	}
	post(f.admin, "/proxy-hosts", proxyForm("a1.example.test", map[string]string{"crowdsec_skip": "on"}), 0, s.createProxyHost)
	aid := proxyID("a1.example.test")
	if !getProxy(aid).CrowdSecSkip {
		t.Fatal("administrator create did not store the choice")
	}
	// Clones: an administrator's keeps the choice, a tenant's does not.
	rec := httptest.NewRecorder()
	s.cloneProxyHost(rec, asUser(postForm(t, "/proxy-hosts/x/clone", nil), sid, f.admin, map[string]string{"id": strconv.FormatInt(aid, 10)}))
	if !getProxy(proxyID("a1.example.test (copy)")).CrowdSecSkip {
		t.Fatal("administrator's clone lost the choice")
	}
	if err := models.SetProxyHostCrowdSecSkip(conn, tid, true); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	s.cloneProxyHost(rec, asUser(postForm(t, "/proxy-hosts/x/clone", nil), sid, f.tenant, map[string]string{"id": strconv.FormatInt(tid, 10)}))
	if getProxy(proxyID("t1.example.test (copy)")).CrowdSecSkip {
		t.Fatal("a tenant's clone kept the exclusion")
	}

	// --- redirections ---
	redirForm := func(domain string, extra map[string]string) url.Values {
		v := formFor(map[string]string{"domains": domain, "forward_domain": "target.example.test", "forward_http_code": "301", "enabled": "on", "ssl_enabled": "on", "forward_scheme": "auto"})
		for k, val := range extra {
			v.Set(k, val)
		}
		return v
	}
	redirID := func(domain string) int64 {
		t.Helper()
		hosts, _ := models.ListRedirectionHosts(conn, sid, 0, true, nil)
		for _, h := range hosts {
			if h.Domains == domain {
				return h.ID
			}
		}
		t.Fatalf("no redirection %s", domain)
		return 0
	}
	getRedir := func(id int64) *models.RedirectionHost {
		h, err := models.GetRedirectionHost(conn, id)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	n0 = loadsBefore()
	post(f.tenant, "/redirection-hosts", redirForm("tr.example.test", map[string]string{"crowdsec_skip": "on", "appsec_enabled": "on"}), 0, s.createRedirectionHost)
	protectedInEveryLoad("tr.example.test", n0)
	trid := redirID("tr.example.test")
	if h := getRedir(trid); h.CrowdSecSkip || !h.AppSecEnabled {
		t.Fatalf("tenant redirect create: skip=%v appsec=%v", h.CrowdSecSkip, h.AppSecEnabled)
	}
	post(f.admin, "/redirection-hosts/x", redirForm("tr.example.test", map[string]string{"crowdsec_skip": "on"}), trid, s.updateRedirectionHost)
	post(f.tenant, "/redirection-hosts/x", redirForm("tr.example.test", nil), trid, s.updateRedirectionHost)
	if !getRedir(trid).CrowdSecSkip {
		t.Fatal("tenant redirect save cleared the administrator's choice")
	}
	if err := models.SetRedirectionHostCrowdSecSkip(conn, trid, false); err != nil {
		t.Fatal(err)
	}
	post(f.tenant, "/redirection-hosts/x", redirForm("tr.example.test", map[string]string{"crowdsec_skip": "on"}), trid, s.updateRedirectionHost)
	if getRedir(trid).CrowdSecSkip {
		t.Fatal("tenant redirect update set the exclusion")
	}

	// --- Advanced routes ---
	rawForm := func(host string, extra map[string]string) url.Values {
		v := formFor(map[string]string{"label": host, "enabled": "on",
			"json_data": `{"match":[{"host":["` + host + `"]}],"handle":[{"handler":"static_response","body":"ok"}],"terminal":true}`})
		for k, val := range extra {
			v.Set(k, val)
		}
		return v
	}
	rawID := func(label string) int64 {
		t.Helper()
		rs, _ := models.ListRawRoutes(conn, sid, 0, true, nil)
		for _, r := range rs {
			if r.Label == label {
				return r.ID
			}
		}
		t.Fatalf("no Advanced route %s", label)
		return 0
	}
	getRaw := func(id int64) *models.RawRoute {
		r, err := models.GetRawRoute(conn, id)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	n0 = loadsBefore()
	post(f.tenant, "/raw-routes", rawForm("traw.example.test", map[string]string{"crowdsec_skip": "on", "appsec_enabled": "on"}), 0, s.createRawRoute)
	protectedInEveryLoad("traw.example.test", n0)
	rid := rawID("traw.example.test")
	if r := getRaw(rid); r.CrowdSecSkip || !r.AppSecEnabled {
		t.Fatalf("tenant raw create: skip=%v appsec=%v", r.CrowdSecSkip, r.AppSecEnabled)
	}
	post(f.tenant, "/raw-routes/x", rawForm("traw.example.test", map[string]string{"crowdsec_skip": "on", "appsec_enabled": "on"}), rid, s.updateRawRoute)
	if getRaw(rid).CrowdSecSkip {
		t.Fatal("tenant raw update set the exclusion")
	}
	post(f.admin, "/raw-routes/x", rawForm("traw.example.test", map[string]string{"crowdsec_skip": "on"}), rid, s.updateRawRoute)
	post(f.tenant, "/raw-routes/x", rawForm("traw.example.test", nil), rid, s.updateRawRoute)
	if r := getRaw(rid); !r.CrowdSecSkip || r.AppSecEnabled {
		t.Fatalf("after admin+tenant saves: skip=%v appsec=%v, want true false", r.CrowdSecSkip, r.AppSecEnabled)
	}
	post(f.admin, "/raw-routes", rawForm("araw.example.test", map[string]string{"crowdsec_skip": "on"}), 0, s.createRawRoute)
	if !getRaw(rawID("araw.example.test")).CrowdSecSkip {
		t.Fatal("administrator raw create did not store the choice")
	}
}

// A copy on another server ("Also deploy to", fleet sync) takes the
// exclusion from the stored source row, not from what the caller passes.
func TestFleetCopyTakesCrowdSecSkipFromTheStoredRow(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	target, err := models.CreateCaddyServer(f.conn, &models.CaddyServer{Name: "Second", AdminURL: "http://127.0.0.1:1", Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	p := models.ProxyHost{Domains: "copy.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080, Enabled: true, SSLEnabled: true, AppSecEnabled: true}
	id, err := models.CreateProxyHost(f.conn, f.sid, f.tenant.ID, &p)
	if err != nil {
		t.Fatal(err)
	}
	src, _ := models.GetProxyHost(f.conn, id)
	forged := *src
	forged.CrowdSecSkip = true // the caller's copy says excluded; the row does not
	res, err := f.s.upsertFleetProxyHost(f.sid, target, forged, f.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := models.GetProxyHost(f.conn, res.ID)
	if got.CrowdSecSkip || !got.AppSecEnabled {
		t.Fatalf("copy: skip=%v appsec=%v, want false true", got.CrowdSecSkip, got.AppSecEnabled)
	}
	if err := models.SetProxyHostCrowdSecSkip(f.conn, id, true); err != nil {
		t.Fatal(err)
	}
	src, _ = models.GetProxyHost(f.conn, id)
	res, err = f.s.upsertFleetProxyHost(f.sid, target, *src, f.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ = models.GetProxyHost(f.conn, res.ID); !got.CrowdSecSkip || !res.Changed {
		t.Fatalf("copy after the administrator excluded the source: skip=%v changed=%v", got.CrowdSecSkip, res.Changed)
	}
	// Redirection and Advanced route copies do the same.
	rh := models.RedirectionHost{Domains: "rcopy.example.test", ForwardDomain: "t.example.test", Enabled: true}
	rhID, _ := models.CreateRedirectionHost(f.conn, f.sid, 0, &rh)
	srh, _ := models.GetRedirectionHost(f.conn, rhID)
	srh.CrowdSecSkip = true
	rres, err := f.s.upsertFleetRedirectionHost(f.sid, target, *srh, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := models.GetRedirectionHost(f.conn, rres.ID); got.CrowdSecSkip {
		t.Fatal("redirection copy took the caller's exclusion")
	}
	rr := models.RawRoute{Label: "rawcopy", Enabled: true, JSONData: `{"match":[{"host":["rawcopy.example.test"]}],"handle":[{"handler":"static_response"}]}`}
	rrID, _ := models.CreateRawRoute(f.conn, f.sid, 0, &rr)
	_ = models.SetRawRouteCrowdSecSkip(f.conn, rrID, true)
	srr, _ := models.GetRawRoute(f.conn, rrID)
	srr.CrowdSecSkip = false
	rawRes, err := f.s.upsertFleetRawRoute(f.sid, target, *srr, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := models.GetRawRoute(f.conn, rawRes.ID); !got.CrowdSecSkip {
		t.Fatal("Advanced route copy lost the stored exclusion")
	}
}

// The three forms render the options; a non-admin sees the exclusion box
// disabled.
func TestRouteFormsRenderCrowdSecOptions(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	s, conn, sid := f.s, f.conn, f.sid
	p := models.ProxyHost{Domains: "render.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080, Enabled: true, AppSecEnabled: true}
	pid, _ := models.CreateProxyHost(conn, sid, f.tenant.ID, &p)
	_ = models.SetProxyHostCrowdSecSkip(conn, pid, true)
	rh := models.RedirectionHost{Domains: "rrender.example.test", ForwardDomain: "t.example.test", Enabled: true}
	rhID, _ := models.CreateRedirectionHost(conn, sid, f.tenant.ID, &rh)
	rr := models.RawRoute{Label: "rrender", Enabled: true, JSONData: `{"match":[{"host":["rawrender.example.test"]}],"handle":[{"handler":"static_response"}]}`}
	rrID, _ := models.CreateRawRoute(conn, sid, f.tenant.ID, &rr)

	render := func(u *models.User, handler func(http.ResponseWriter, *http.Request), id int64) string {
		t.Helper()
		rec := httptest.NewRecorder()
		handler(rec, asUser(httptest.NewRequest(http.MethodGet, "/x", nil), sid, u, map[string]string{"id": strconv.FormatInt(id, 10)}))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	checkbox := func(body, name string) string {
		i := strings.Index(body, `name="`+name+`"`)
		if i < 0 {
			t.Fatalf("no %s checkbox", name)
		}
		start := strings.LastIndex(body[:i], "<input")
		end := strings.Index(body[i:], ">")
		return body[start : i+end]
	}
	for _, tc := range []struct {
		name    string
		handler func(http.ResponseWriter, *http.Request)
		id      int64
	}{{"proxy", s.editProxyHost, pid}, {"redirect", s.editRedirectionHost, rhID}, {"raw", s.editRawRoute, rrID}} {
		admin := render(f.admin, tc.handler, tc.id)
		tenant := render(f.tenant, tc.handler, tc.id)
		for _, body := range []string{admin, tenant} {
			if !strings.Contains(body, "Exclude this route from CrowdSec IP blocking") || !strings.Contains(body, "Enable AppSec inspection") {
				t.Fatalf("%s: the CrowdSec card is missing", tc.name)
			}
			if !strings.Contains(body, "data-crowdsec-off") {
				t.Fatalf("%s: no note that CrowdSec is off for this server", tc.name)
			}
		}
		if strings.Contains(checkbox(admin, "crowdsec_skip"), "disabled") {
			t.Fatalf("%s: the exclusion box is disabled for an administrator", tc.name)
		}
		if !strings.Contains(checkbox(tenant, "crowdsec_skip"), "disabled") || !strings.Contains(tenant, "Only an administrator can change this.") {
			t.Fatalf("%s: the exclusion box is not disabled for a non-admin", tc.name)
		}
		if strings.Contains(checkbox(tenant, "appsec_enabled"), "disabled") {
			t.Fatalf("%s: AppSec is disabled for a non-admin", tc.name)
		}
	}
	proxyBody := render(f.tenant, s.editProxyHost, pid)
	if !strings.Contains(checkbox(proxyBody, "crowdsec_skip"), "checked") || !strings.Contains(checkbox(proxyBody, "appsec_enabled"), "checked") {
		t.Fatal("stored choices are not shown checked")
	}
	f.enableCrowdSec(t, "")
	body := render(f.admin, s.editProxyHost, pid)
	if strings.Contains(body, "data-crowdsec-off") || !strings.Contains(body, "data-appsec-off") {
		t.Fatal("with CrowdSec on and no AppSec URL, only the AppSec note belongs")
	}
	f.enableCrowdSec(t, "http://crowdsec:7422/")
	if body := render(f.admin, s.editProxyHost, pid); strings.Contains(body, "data-appsec-off") || strings.Contains(body, "data-crowdsec-off") {
		t.Fatal("notes shown while everything is set up")
	}
}

// Settings refuses an AppSec URL on a Caddy whose bouncer lacks AppSec,
// asking through /adapt only.
func TestValidateCrowdSecServersChecksAppSec(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	crowd := crowdSecConfig{Enabled: true, APIKey: "k", ServerIDs: map[int64]bool{f.sid: true}, AppSecURL: "http://crowdsec:7422/", AppSecMaxBodyKB: 64, AppSecFailOpen: true}
	if err := f.s.validateCrowdSecServers(crowd); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	probe := f.adapts[len(f.adapts)-1]
	f.mu.Unlock()
	for _, want := range []string{"appsec_url", "appsec_max_body_bytes", "appsec_fail_open", "\t\tappsec\n"} {
		if !strings.Contains(probe, want) {
			t.Fatalf("AppSec probe lacks %q:\n%s", want, probe)
		}
	}
	if strings.Contains(probe, "appsec_timeout") {
		t.Fatal("probe asks about an option that is not used")
	}
	f.mu.Lock()
	f.adaptErr = `Caddyfile:5 - Error during parsing: invalid configuration token "appsec_url" provided`
	f.mu.Unlock()
	crowd.AppSecURL = "http://crowdsec:7422/"
	if err := f.s.validateCrowdSecServers(crowd); err == nil || !strings.Contains(err.Error(), "does not support CrowdSec AppSec") {
		t.Fatalf("a Caddy without AppSec support: err = %v", err)
	}
	// Without an AppSec URL the AppSec probe is not made.
	crowd.AppSecURL = ""
	if err := f.s.validateCrowdSecServers(crowd); err != nil {
		t.Fatalf("CrowdSec without AppSec on that Caddy: %v", err)
	}
	f.mu.Lock()
	for _, a := range f.adapts {
		if strings.Contains(a, "/load") {
			t.Fatal("the check loaded a config")
		}
	}
	n := len(f.loads)
	f.mu.Unlock()
	if n != 0 {
		t.Fatalf("the check loaded %d configs; it must only /adapt", n)
	}
}

// The settings page shows the AppSec fields.
func TestSettingsPageRendersAppSecFields(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	f.enableCrowdSec(t, "http://crowdsec:7422/")
	rec := httptest.NewRecorder()
	f.s.getSettings(rec, asUser(httptest.NewRequest(http.MethodGet, "/settings/integrations", nil), f.sid, f.admin, map[string]string{"section": "integrations"}))
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, body)
	}
	for _, want := range []string{`name="crowdsec_appsec_url"`, `value="http://crowdsec:7422/"`, `name="crowdsec_appsec_max_body_kb"`, `value="10240"`, `name="crowdsec_appsec_timeout"`, `name="crowdsec_appsec_fail_open"`, "AppSec (application firewall)"} {
		if !strings.Contains(body, want) {
			t.Fatalf("settings page lacks %s", want)
		}
	}
}

// The save preview (an applied /load, T-0965) wraps routes as the sync
// does, including the unsaved row's choices.
func TestSavePreviewAppliesPerRouteCrowdSecChoices(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	f.enableCrowdSec(t, "http://crowdsec:7422/")
	proxies := []models.ProxyHost{
		{ID: 0, Domains: "pskip.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 80, Enabled: true, CrowdSecSkip: true},
		{ID: 0, Domains: "pappsec.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 80, Enabled: true, AppSecEnabled: true},
	}
	raws := []models.RawRoute{{Label: "r", Enabled: true, CrowdSecSkip: true, AppSecEnabled: true,
		JSONData: `{"match":[{"host":["praw.example.test"]}],"handle":[{"handler":"static_response"}]}`}}
	if msg := f.s.validateProposedConfig(f.sid, proxies, nil, raws, nil); msg != "" {
		t.Fatal(msg)
	}
	srv0 := routesByKey(f.lastLoad(t), "srv0")
	for key, want := range map[string][]string{
		"pskip.example.test":   {"reverse_proxy"},
		"pappsec.example.test": {"crowdsec", "appsec", "reverse_proxy"},
		"praw.example.test":    {"appsec", "static_response"},
	} {
		if got := srv0[key]; !reflect.DeepEqual(got, want) {
			t.Errorf("preview %s = %v, want %v", key, got, want)
		}
	}
}

// T-1169: the server's excluded hosts are matched against the host matcher
// only of routes CaddyUI wrote it for. A non-admin's Advanced route that
// names an excluded host in its own JSON keeps IP blocking; an
// administrator's Advanced route and a proxy host on that name are still
// excluded, and a tenant row an administrator excluded itself stays out.
func TestCrowdSecExcludedHostsIgnoreTenantRouteJSON(t *testing.T) {
	f := newCrowdSecSyncFixture(t)
	f.enableCrowdSec(t, "")
	p := models.ProxyHost{Domains: "excluded.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.10", ForwardPort: 8080, Enabled: true, SSLEnabled: true}
	if _, err := models.CreateProxyHost(f.conn, f.sid, 0, &p); err != nil {
		t.Fatal(err)
	}
	mk := func(owner int64, label, hosts string) models.RawRoute {
		rr := models.RawRoute{Label: label, Enabled: true, JSONData: `{"match":[{"host":[` + hosts + `]}],"handle":[{"handler":"static_response","body":"` + label + `"}]}`}
		id, err := models.CreateRawRoute(f.conn, f.sid, owner, &rr)
		if err != nil {
			t.Fatal(err)
		}
		rr.ID = id
		return rr
	}
	mk(f.tenant.ID, "tenant", `"tenant-own.example.test","excluded2.example.test"`)
	mk(0, "admin", `"excluded2.example.test"`)
	skipped := mk(f.tenant.ID, "tenant-skip", `"excluded2.example.test"`)
	if err := models.SetRawRouteCrowdSecSkip(f.conn, skipped.ID, true); err != nil {
		t.Fatal(err)
	}
	proxies, _ := models.ListProxyHosts(f.conn, f.sid, 0, true, nil)
	redirs, _ := models.ListRedirectionHosts(f.conn, f.sid, 0, true, nil)
	raws, _ := models.ListRawRoutes(f.conn, f.sid, 0, true, nil)
	crowd := loadCrowdSecConfig(f.conn)
	crowd.ExcludedHosts = map[string]bool{"excluded.example.test": true, "excluded2.example.test": true}
	g := f.s.newTenantGuard(false)
	routes := protectRoutesWithCrowdSec(f.s.buildMergedRoutesG(g, proxies, redirs, httpsRawRoutes(raws)), crowd, f.sid, g)
	got := map[string][]string{}
	for _, r := range routes {
		m, _ := r.(map[string]any)
		b, _ := json.Marshal(m)
		names := handlerNames(m)
		for _, label := range []string{"tenant-skip", "tenant", "admin"} {
			if strings.Contains(string(b), `"body":"`+label+`"`) {
				got[label] = names
			}
		}
		if strings.Contains(string(b), `"excluded.example.test"`) && strings.Contains(string(b), "reverse_proxy") {
			got["proxy"] = names
		}
	}
	if names := got["tenant"]; len(names) == 0 || names[0] != "crowdsec" {
		t.Errorf("tenant Advanced route naming an excluded host = %v, want crowdsec first", names)
	}
	if names := got["admin"]; len(names) == 0 || strings.Contains(strings.Join(names, ","), "crowdsec") {
		t.Errorf("admin Advanced route on an excluded host = %v, want no crowdsec", names)
	}
	if names := got["tenant-skip"]; len(names) == 0 || strings.Contains(strings.Join(names, ","), "crowdsec") {
		t.Errorf("tenant route an admin excluded = %v, want no crowdsec", names)
	}
	if names := got["proxy"]; len(names) == 0 || names[0] == "crowdsec" {
		t.Errorf("proxy host on an excluded host = %v, want no crowdsec", names)
	}
}
