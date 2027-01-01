// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

func TestExternalRouteInventory(t *testing.T) {
	route := func(host, secret string) map[string]any {
		return map[string]any{"match": []map[string]any{{"host": []string{host}}}, "handle": []any{map[string]any{"handler": "headers", "request": map[string]any{"set": map[string][]string{"Authorization": {secret}}}}}}
	}
	a, b := route("a.example.test", "secret-a"), route("b.example.test", "secret-b")
	anonymous := map[string]any{"handle": []any{map[string]any{"handler": "static_response", "body": "secret-body"}}}
	inventory := func(routes ...any) routeInventory {
		t.Helper()
		cfg := map[string]any{}
		applyRoutes(cfg, routes)
		servers := configGet(cfg, []string{"apps", "http", "servers"}).(map[string]any)
		servers["unmanaged"] = servers["srv0"]
		inv, err := inventoryRoutes(cfg)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(inv)
		if strings.Contains(string(raw), "secret-") || strings.Contains(string(raw), "unmanaged") {
			t.Fatal("unexpected data in route inventory")
		}
		// A live read decodes the typed values produced by the builder.
		encoded, _ := json.Marshal(cfg)
		var decoded map[string]any
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatal(err)
		}
		got, err := inventoryRoutes(decoded)
		if err != nil || len(routeDifferences(inv, got)) != 0 {
			t.Fatal("round trip changed the route inventory")
		}
		return inv
	}
	base := inventory(a, b)
	for _, tc := range []struct {
		name string
		live routeInventory
		want []routeChange
	}{
		{"unchanged", inventory(a, b), nil},
		{"same host", inventory(route("a.example.test", "secret-c"), b), []routeChange{{"srv0", "a.example.test", "changed"}}},
		{"removed", inventory(a), []routeChange{{"srv0", "b.example.test", "removed"}}},
		{"no matcher", inventory(anonymous, a, b), []routeChange{{"srv0", "", "added"}}},
		{"duplicate", inventory(a, a, b), []routeChange{{"srv0", "a.example.test", "changed"}}},
		{"order", inventory(b, a), []routeChange{{"srv0", "", "reordered"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := routeDifferences(base, tc.live); !slices.Equal(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
	cfg := map[string]any{}
	applyPlainHTTPServer(cfg, []any{a})
	servers := configGet(cfg, []string{"apps", "http", "servers"}).(map[string]any)
	servers[rawListenServerPrefix+"8080"] = map[string]any{"routes": []any{b}}
	other, err := inventoryRoutes(cfg)
	if err != nil || len(other["caddyui_http"]) != 1 || len(other[rawListenServerPrefix+"8080"]) != 1 {
		t.Fatalf("missing managed listener: %v %v", other, err)
	}
}

// Insert a route through a different writer, before CaddyUI even reads the ETag.
func addExternalRoute(t *testing.T, a *tagAdmin, host string) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	cfg := a.store.live.(map[string]any)
	srv := configGet(cfg, []string{"apps", "http", "servers", "srv0"}).(map[string]any)
	routes, _ := srv["routes"].([]any)
	route := map[string]any{
		"match":  []any{map[string]any{"host": []any{host}}},
		"handle": []any{map[string]any{"handler": "static_response", "body": "external"}},
	}
	srv["routes"] = append(routes, route)
	a.version++
}

func TestExternalRouteBeforePreview(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	f.sync(t)
	addExternalRoute(t, a, "outside.example.test")
	before := len(a.writes)
	w := saveTaggedHost(t, f)
	if w.Code != http.StatusSeeOther || f.s.syncErrorFor(f.sid) != nil {
		t.Fatalf("save failed: status %d, sync error %v", w.Code, f.s.syncErrorFor(f.sid))
	}
	if len(a.writes)-before != 2 {
		t.Fatalf("expected the preview and final write only, got %v", a.writes[before:])
	}
	if strings.Contains(f.liveJSON(), "outside.example.test") {
		t.Fatal("reporting an external change must not change the routes CaddyUI deploys")
	}
	snaps := f.autoSnapshots(t)
	if len(snaps) == 0 || !strings.Contains(snaps[0].ConfigJSON, "outside.example.test") {
		t.Fatal("the snapshot must still contain the external route from before the preview")
	}
	ref := readRouteRef(t, f)
	if !slices.Equal(ref.Last, []routeChange{{"srv0", "outside.example.test", "added"}}) || ref.SeenAt.IsZero() {
		t.Fatalf("report must use the pre-preview routes, got %+v", ref.Last)
	}
}

func TestExternalRouteInterruptedPreview(t *testing.T) {
	for _, step := range []string{"sync failure", "restart"} {
		t.Run(step, func(t *testing.T) {
			f := newSnap293Fixture(t)
			a := withTags(t, f)
			f.sync(t)
			f.host(t, "preview.example.test", false)
			hosts, redirs, raws, certs, ok := f.s.serverResources(f.sid)
			if !ok {
				t.Fatal("could not load server resources")
			}
			if msg := f.s.validateProposedConfig(f.sid, hosts, redirs, raws, certs); msg != "" {
				t.Fatal(msg)
			}
			if !strings.Contains(f.liveJSON(), "preview.example.test") || !f.s.hasProtectedPreview(f.sid) {
				t.Fatal("expected the preview to be live")
			}
			if step == "restart" {
				f.s = newRenderingTestServer(t, f.s.DB)
			} else {
				a.mu.Lock()
				a.failRead = true
				a.mu.Unlock()
				err := f.s.syncCaddy(f.sid, false)
				a.mu.Lock()
				a.failRead = false
				a.mu.Unlock()
				if err == nil || f.s.hasProtectedPreview(f.sid) {
					t.Fatal("expected sync to fail and release the preview")
				}
			}
			srv, err := models.GetCaddyServer(f.s.DB, f.sid)
			if err != nil {
				t.Fatal(err)
			}
			f.s.healthFailures = map[int64]int{}
			f.s.pollOneServer(t.Context(), *srv)
			if ref := readRouteRef(t, f); ref.Active || len(ref.Last) != 0 || ref.Notified != "" {
				t.Fatalf("reported our own preview: %+v", ref.Last)
			}
			addExternalRoute(t, a, "outside.example.test")
			f.s.pollOneServer(t.Context(), *srv)
			if ref := readRouteRef(t, f); !ref.Active || len(ref.Last) != 1 || ref.Last[0].Hosts != "outside.example.test" {
				t.Fatalf("expected just the outside change: %+v", ref.Last)
			}
		})
	}
}

func TestExternalRoutePollAcrossRollback(t *testing.T) {
	f := newSnap293Fixture(t)
	withTags(t, f)
	f.sync(t)
	srv, err := models.GetCaddyServer(f.s.DB, f.sid)
	if err != nil {
		t.Fatal(err)
	}
	prior, err := models.GetSetting(f.s.DB, routeReferenceKey(f.sid))
	if err != nil {
		t.Fatal(err)
	}
	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unhealthy.Close()
	host := &models.ProxyHost{Domains: hostportOf(t, unhealthy.URL), ForwardScheme: "http", ForwardHost: "app", ForwardPort: 8080, Enabled: true,
		Expectations: `[{"label":"home","method":"GET","scheme":"http","path":"/","expect_status":200}]`}
	if _, err := models.CreateProxyHost(f.s.DB, f.sid, 0, host); err != nil {
		t.Fatal(err)
	}
	err = f.s.syncCaddy(f.sid, false)
	if hold := f.s.syncHoldFor(f.sid); err == nil || hold == nil || !hold.RolledBack {
		t.Fatalf("expected a failed check and rollback, got %v, %v", err, hold)
	}
	// The poll started before the sync, read the short-lived config and
	// finished after the rollback restored the original routes.
	f.caddy.mu.Lock()
	loads := slices.Clone(f.caddy.loads)
	f.caddy.mu.Unlock()
	if len(loads) != 3 || !strings.Contains(loads[1].body, "app:8080") {
		t.Fatal("expected the initial write, the temporary host and the rollback")
	}
	f.s.observePolledRoutes(f.sid, srv.AdminURL, prior, []byte(loads[1].body))
	initial := decodeRouteReference(prior, srv.AdminURL)
	ref := readRouteRef(t, f)
	if ref.Writes != initial.Writes+2 || len(routeDifferences(ref.Written, initial.Written)) != 0 {
		t.Fatal("the write and rollback should advance the counter and restore the original routes")
	}
	if ref.Active || len(ref.Last) != 0 {
		t.Fatalf("late poll reported our temporary config: %+v", ref.Last)
	}
}

func readRouteRef(t *testing.T, f *snap293Fixture) routeReference {
	t.Helper()
	srv, err := models.GetCaddyServer(f.s.DB, f.sid)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := f.s.routeReference(f.sid, srv.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func TestExternalRouteReference(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{true: "legacy", false: "etag"}[legacy], func(t *testing.T) {
			f := newSnap293Fixture(t)
			a := withTags(t, f)
			a.omitTag = legacy
			f.sync(t)
			if ref := readRouteRef(t, f); len(ref.Written["srv0"]) == 0 || len(ref.Last) != 0 {
				t.Fatal("the first sync must only establish a reference")
			}
			if _, err := models.CreateProxyHost(f.s.DB, f.sid, 0, &models.ProxyHost{Domains: "edited.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.6", ForwardPort: 8090, Enabled: true, SSLEnabled: true}); err != nil {
				t.Fatal(err)
			}
			f.sync(t)
			if ref := readRouteRef(t, f); len(ref.Last) != 0 {
				t.Fatalf("DB edit reported as external: %+v", ref.Last)
			}
			addExternalRoute(t, a, "outside.example.test")
			f.sync(t)
			ref := readRouteRef(t, f)
			if len(ref.Last) != 1 || ref.Last[0].Hosts != "outside.example.test" {
				t.Fatalf("missing external change: %+v", ref.Last)
			}
			f.sync(t)
			if next := readRouteRef(t, f); !ref.SeenAt.Equal(next.SeenAt) || next.Notified != "" {
				t.Fatal("repeated sync should keep the dated report without another alert")
			}
		})
	}
}

func TestExternalRouteReferenceIsolation(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	f.sync(t)
	srv, _ := models.GetCaddyServer(f.s.DB, f.sid)
	for _, tc := range []struct {
		id       int64
		endpoint string
	}{{f.sid + 1, srv.AdminURL}, {f.sid, "http://other.example.test:2019"}} {
		if ref, err := f.s.routeReference(tc.id, tc.endpoint); err != nil || ref.Written != nil {
			t.Fatal("shared reference across servers or endpoints")
		}
	}
	original, _ := models.GetSetting(f.s.DB, routeReferenceKey(f.sid))
	a.before = func(a *tagAdmin, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/config/" {
			a.changeOutside()
		}
	}
	if err := f.s.syncCaddy(f.sid, false); err == nil {
		t.Fatal("expected a conditional write conflict")
	}
	if got, _ := models.GetSetting(f.s.DB, routeReferenceKey(f.sid)); got != original {
		t.Fatal("changed the reference on a failed write")
	}
}

func TestExternalRouteNotice(t *testing.T) {
	f := newSnap293Fixture(t)
	messages := make(chan string, 8)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		messages <- string(b)
	}))
	defer receiver.Close()
	if err := models.SetSetting(f.s.DB, settingNotifyNtfyURL, receiver.URL); err != nil {
		t.Fatal(err)
	}
	sync := func(body string) {
		t.Helper()
		cfg := map[string]any{}
		applyRoutes(cfg, []any{map[string]any{"handle": []any{map[string]any{"body": body}}}})
		f.s.recordRouteWrite(f.sid, "http://example.test", cfg, map[string]any{})
	}
	received := func() {
		t.Helper()
		select {
		case msg := <-messages:
			if !strings.Contains(msg, "/import") || strings.Contains(msg, "secret") {
				t.Fatalf("unexpected notice: %s", msg)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("missing route notice")
		}
	}
	sync("initial")
	sync("secret-a")
	received()
	sync("secret-a")
	sync("secret-b")
	received()
	receiver.Close()
	if len(messages) != 0 {
		t.Fatal("duplicate notification")
	}
}

func importHTML(t *testing.T, f *snap293Fixture, language string) string {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/import", nil)
	r.Header.Set("Accept-Language", language)
	w := httptest.NewRecorder()
	f.s.getImport(w, asUser(r, f.sid, f.admin, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /import: %d", w.Code)
	}
	return w.Body.String()
}

func TestImportConfigReadError(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	a.failRead = true
	page := importHTML(t, f, "en")
	if !strings.Contains(page, ">caddy admin status 503<") {
		t.Fatal("show the reason for the failed read, without the response body")
	}
}

func TestExternalRouteReport(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	if !strings.Contains(importHTML(t, f, "en"), translations().T("en", "page.import.routes.waiting")) {
		t.Fatal("missing initial state")
	}
	f.sync(t)
	if strings.Contains(importHTML(t, f, "en"), "id=\"route-report\"") {
		t.Fatal("unchanged sync flagged")
	}
	addExternalRoute(t, a, "outside.example.test")
	before, _ := models.GetSetting(f.s.DB, routeReferenceKey(f.sid))
	n := len(a.writes)
	html := importHTML(t, f, "en")
	section, _, ok := strings.Cut(html, "</section>")
	if !ok || !strings.Contains(section, "HTTP routes differ") || !strings.Contains(section, "outside.example.test") {
		t.Fatal("live difference missing")
	}
	// Language catalogs can land separately. Exercise both a translated
	// report and the normal English fallback for missing keys.
	if page := importHTML(t, f, "fr"); !strings.Contains(page, translations().T("fr", "page.import.routes.live")) || !strings.Contains(page, translations().T("fr", "page.import.routes.added")) {
		t.Fatal("localized live report missing")
	}
	after, _ := models.GetSetting(f.s.DB, routeReferenceKey(f.sid))
	if len(a.writes) != n || before != after {
		t.Fatal("GET /import changed Caddy or the route reference")
	}
	f.sync(t)
	zone := time.FixedZone("TEST", 2*60*60)
	previous := activeLoc.Swap(zone)
	t.Cleanup(func() { activeLoc.Store(previous) })
	html = importHTML(t, f, "en")
	if !strings.Contains(html, readRouteRef(t, f).SeenAt.In(zone).Format("2006-01-02 15:04:05 MST")) {
		t.Fatal("missing report time in the configured time zone")
	}
	if !strings.Contains(html, "Last observed differences") || !strings.Contains(html, "outside.example.test") || strings.Contains(html, "HTTP routes differ") {
		t.Fatal("previous changes incorrectly shown as live")
	}
	if !strings.Contains(importHTML(t, f, "fr"), translations().T("fr", "page.import.routes.previous")) {
		t.Fatal("localized report history missing")
	}
}

func routeDashboard(t *testing.T, f *snap293Fixture, user *models.User) string {
	t.Helper()
	w := httptest.NewRecorder()
	f.s.dashboard(w, asUser(httptest.NewRequest(http.MethodGet, "/", nil), f.sid, user, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("dashboard: %d", w.Code)
	}
	return w.Body.String()
}

func TestExternalRouteBetweenPolls(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	f.sync(t)
	if strings.Contains(routeDashboard(t, f, f.admin), "/import#route-report") {
		t.Fatal("no history before the first difference")
	}
	// A save can replace an external edit before the first health poll.
	addExternalRoute(t, a, "short-lived.example.test")
	f.sync(t)
	seen := readRouteRef(t, f).SeenAt
	for range 2 {
		page := routeDashboard(t, f, f.admin)
		if !strings.Contains(page, "/import#route-report") || !strings.Contains(page, "Last observed differences") {
			t.Fatal("the admin cannot find the change between two polls")
		}
		if strings.Contains(page, "HTTP routes differ") || strings.Contains(page, "short-lived.example.test") {
			t.Fatal("a past change should not be a live warning or expose hosts on the dashboard")
		}
		if !strings.Contains(importHTML(t, f, "en"), "short-lived.example.test") {
			t.Fatal("the report lost the previous change")
		}
		f.sync(t)
		if !readRouteRef(t, f).SeenAt.Equal(seen) {
			t.Fatal("a clean sync changed the detection time")
		}
	}
	if strings.Contains(routeDashboard(t, f, &models.User{ID: f.admin.ID + 1, Role: models.RoleUser}), "/import#route-report") {
		t.Fatal("route history leaked to a non-admin")
	}
}

func TestImportPreviewKeys(t *testing.T) {
	f := newSnap293Fixture(t)
	f.caddy.setLive(t, `{"apps":{"tls":{
		"certificates":{"load_pem":[{"key":"test-secret-pem"}],"load_files":[{"key":"test-secret-file"}]},
		"automation":{"policies":[{"issuers":[{"account_key":"test-secret-account","external_account":{"mac_key":"test-secret-mac"}}]}]}
	}},"storage":{"access_key":"test-secret-access"},"other":{"key":"<visible>"}}`)

	page := importHTML(t, f, "en")
	if strings.Contains(page, "test-secret-") || strings.Count(page, "&lt;redacted&gt;") != 5 {
		t.Error("expected five masked values rendered as readable text")
	}
	if !strings.Contains(page, "&lt;visible&gt;") || strings.Contains(page, "<visible>") {
		t.Error("unrelated keys should stay visible as escaped HTML")
	}
}

func TestExternalRouteReportAdminOnly(t *testing.T) {
	e := newSecEnv(t)
	waiting := translations().T("en", "page.import.routes.waiting")
	for _, who := range []string{"alice", "viewer", ""} {
		w := e.do(t, who, http.MethodGet, "/import", nil)
		if w.Code == http.StatusOK || strings.Contains(w.Body.String(), waiting) {
			t.Fatalf("%q has access to the report", who)
		}
	}
	w := e.do(t, "admin", http.MethodGet, "/import", nil)
	html := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(html, waiting) || !strings.Contains(html, "load_pem") || strings.Contains(html, secKeyMaterial) || strings.Contains(html, secDNSToken) {
		t.Fatalf("unexpected admin preview or credentials exposed (status %d)", w.Code)
	}
}

func TestExternalRouteHealthPoll(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	f.s.healthFailures = map[int64]int{}
	f.sync(t)
	srv, err := models.GetCaddyServer(f.s.DB, f.sid)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := models.GetSetting(f.s.DB, routeReferenceKey(f.sid))
	addExternalRoute(t, a, "api-writer.example.test")
	n := len(a.writes)
	var reads atomic.Int32
	a.before = func(_ *tagAdmin, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/config/" {
			reads.Add(1)
		}
	}
	poll := func() { f.s.pollOneServer(t.Context(), *srv) }
	f.s.syncMu.Lock()
	poll()
	f.s.syncMu.Unlock()
	if readRouteRef(t, f).Active {
		t.Fatal("poll reported transient sync state")
	}
	f.s.recordPreviewBefore(f.sid, map[string]any{}, "{}", map[string]any{}, true)
	poll()
	if readRouteRef(t, f).Active {
		t.Fatal("poll reported transient preview")
	}
	f.s.clearPreviewBefore(f.sid)
	poll()
	ref := readRouteRef(t, f)
	if !ref.Active || len(ref.Last) != 1 || ref.Last[0].Hosts != "api-writer.example.test" {
		t.Fatal("no alert before sync")
	}
	poll()
	if next := readRouteRef(t, f); !ref.SeenAt.Equal(next.SeenAt) || reads.Load() != 4 || len(a.writes) != n {
		t.Fatal("poll repeated the notice or made extra requests")
	}
	dashboard := func(u *models.User) bool {
		t.Helper()
		page := routeDashboard(t, f, u)
		return strings.Contains(page, "/import#route-report") && strings.Contains(page, translations().T(u.Locale, "page.import.routes.review"))
	}
	f.admin.Locale = "fr"
	if !dashboard(f.admin) || dashboard(&models.User{ID: f.admin.ID + 1, Role: models.RoleUser}) {
		t.Fatal("notice must be visible to admins only")
	}
	delayed := f.liveJSON()
	f.sync(t)
	f.s.observePolledRoutes(f.sid, srv.AdminURL, before, []byte(delayed))
	if next := readRouteRef(t, f); next.Active || !next.SeenAt.Equal(ref.SeenAt) || dashboard(f.admin) {
		t.Fatal("a late health poll or sync renewed the same warning")
	}
}

func TestExternalRouteIncompletePoll(t *testing.T) {
	f := newSnap293Fixture(t)
	f.s.healthFailures = map[int64]int{}
	srv, err := models.GetCaddyServer(f.s.DB, f.sid)
	if err != nil {
		t.Fatal(err)
	}
	// Even a valid JSON prefix must not turn a partial read into a removal.
	for _, body := range []string{"{", "null", "{}" + strings.Repeat(" ", 1<<20)} {
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, body) }))
		srv.AdminURL = api.URL
		cfg := map[string]any{}
		applyRoutes(cfg, []any{map[string]any{"terminal": true}})
		f.s.recordRouteWrite(f.sid, api.URL, nil, cfg)
		f.s.pollOneServer(t.Context(), *srv)
		api.Close()
		ref, _ := f.s.routeReference(f.sid, srv.AdminURL)
		loaded, _ := models.GetCaddyServer(f.s.DB, f.sid)
		if ref.Active || len(ref.Last) != 0 || loaded.Status != models.CaddyServerStatusOnline {
			t.Fatal("bad or oversized response changed health or alerted")
		}
	}
}

func TestExternalRouteLargeConfig(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	f.s.healthFailures = map[int64]int{}
	f.sync(t)
	srv, err := models.GetCaddyServer(f.s.DB, f.sid)
	if err != nil {
		t.Fatal(err)
	}
	addExternalRoute(t, a, "large.example.test")
	a.store.mu.Lock()
	a.store.live.(map[string]any)["padding"] = strings.Repeat("x", 1<<20)
	a.store.mu.Unlock()

	// A bounded health check skips the comparison. The two full reads
	// still see the edit, first live and then in the saved report.
	f.s.pollOneServer(t.Context(), *srv)
	if ref := readRouteRef(t, f); ref.Active || len(ref.Last) != 0 {
		t.Fatal("health poll compared a partial response")
	}
	html := importHTML(t, f, "en")
	if !strings.Contains(html, "HTTP routes differ") || !strings.Contains(html, "large.example.test") {
		t.Fatal("missing live report for a large configuration")
	}
	f.sync(t)
	if ref := readRouteRef(t, f); ref.Active || len(ref.Last) != 1 || ref.Last[0].Hosts != "large.example.test" {
		t.Fatal("missing historical report after sync")
	}
}

// Use Caddy's API as a second writer, then exercise the actual admin page
// and save flow. The UI must see the external route before and after the
// preview, without issuing any extra write or exposing its header value.
func TestExternalRouteWithRealCaddy(t *testing.T) {
	client, endpoint := localSyncCaddy(t)
	f := newSnap293Fixture(t)
	srv, err := models.GetCaddyServer(f.s.DB, f.sid)
	if err != nil {
		t.Fatal(err)
	}
	srv.AdminURL = endpoint
	if err := models.UpdateCaddyServer(f.s.DB, srv); err != nil {
		t.Fatal(err)
	}
	f.sync(t)
	if strings.Contains(importHTML(t, f, "en"), "id=\"route-report\"") {
		t.Fatal("Caddy round trip reported as external")
	}
	cfg, _, err := client.FetchConfig()
	if err != nil {
		t.Fatal(err)
	}
	server := configGet(cfg, []string{"apps", "http", "servers", "srv0"}).(map[string]any)
	route := map[string]any{
		"match":  []any{map[string]any{"host": []string{"api-writer.example.test"}}},
		"handle": []any{map[string]any{"handler": "static_response", "body": "external", "headers": map[string][]string{"Set-Cookie": {"sid=sensitive-example"}}}},
	}
	server["routes"] = append([]any{route}, server["routes"].([]any)...)
	if err := client.LoadConfig(cfg); err != nil {
		t.Fatal(err)
	}
	_, raw, tag, err := client.FetchConfigVersion()
	if err != nil || tag == "" || !strings.Contains(raw, "sensitive-example") {
		t.Fatal("external writer did not apply the route")
	}
	f.s.healthFailures = map[int64]int{}
	f.s.pollOneServer(t.Context(), *srv)
	notice := readRouteRef(t, f)
	if !notice.Active || len(notice.Last) != 1 || notice.Last[0].Hosts != "api-writer.example.test" {
		t.Fatal("health check did not detect the API change before sync")
	}
	html := importHTML(t, f, "en")
	if !strings.Contains(html, "HTTP routes differ") || !strings.Contains(html, "api-writer.example.test") || strings.Contains(html, "sensitive-example") {
		t.Fatal("live report missing or secret leaked")
	}
	_, after, afterTag, err := client.FetchConfigVersion()
	if err != nil || tag != afterTag || raw != after {
		t.Fatal("import preview changed live configuration")
	}
	w := saveTaggedHost(t, f)
	if w.Code != http.StatusSeeOther || f.s.syncErrorFor(f.sid) != nil {
		t.Fatalf("save failed: %d / %v", w.Code, f.s.syncErrorFor(f.sid))
	}
	_, raw, err = client.FetchConfig()
	if err != nil || strings.Contains(raw, "api-writer.example.test") || !strings.Contains(raw, "other.example.test") {
		t.Fatal("unexpected sync result")
	}
	html = importHTML(t, f, "en")
	if ref := readRouteRef(t, f); ref.Active || !ref.SeenAt.Equal(notice.SeenAt) {
		t.Fatal("sync did not close the active alert or repeated the notification")
	}
	stored, _ := models.GetSetting(f.s.DB, routeReferenceKey(f.sid))
	if !strings.Contains(html, "Last observed differences") || !strings.Contains(html, "api-writer.example.test") || strings.Contains(stored, "sensitive-example") {
		t.Fatal("missing or unredacted history")
	}
	snaps := f.autoSnapshots(t)
	if len(snaps) == 0 || !strings.Contains(snaps[0].ConfigJSON, "api-writer.example.test") {
		t.Fatal("missing pre-preview route in recovery snapshot")
	}
}
