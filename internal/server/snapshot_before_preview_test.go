// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #293: a save's automatic snapshot must hold the live config from
// before the save's first /load (its preview), including routes added
// outside CaddyUI through the Caddy API.

// externalRouteHost is the host of the route "added through the Caddy API".
const externalRouteHost = "external-293.example.test"

// snap293Live is the live config before the save: srv0 with one route
// CaddyUI does not manage.
const snap293Live = `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[` +
	`{"@id":"ext-293","match":[{"host":["` + externalRouteHost + `"]}],"handle":[{"handler":"static_response","body":"external","status_code":200}],"terminal":true}` +
	`]}}}}}`

// configStoreCaddy is a fake Caddy admin API that keeps the config, applies
// /load and the subtree writes a sync makes, and records each /load with the
// config it replaced.
type configStoreCaddy struct {
	mu    sync.Mutex
	live  any
	loads []loadEvent
	// beforeLoad, when set, runs before /load number n (1-based) is applied.
	beforeLoad map[int]func(c *configStoreCaddy)
}

type loadEvent struct {
	replaced string // canonical JSON of the config this /load replaced
	body     string
}

func (c *configStoreCaddy) setLive(t *testing.T, raw string) {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatal(err)
	}
	c.live = v
}

func (c *configStoreCaddy) liveJSON() string {
	b, _ := json.Marshal(c.live)
	return string(b)
}

func splitConfigPath(p string) []string {
	p = strings.Trim(strings.TrimPrefix(p, "/config"), "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

func configGet(v any, segs []string) any {
	for _, s := range segs {
		switch t := v.(type) {
		case map[string]any:
			v = t[s]
		case []any:
			i, err := strconv.Atoi(s)
			if err != nil || i < 0 || i >= len(t) {
				return nil
			}
			v = t[i]
		default:
			return nil
		}
	}
	return v
}

// configSet sets (val != nil) or deletes (del) the value at segs.
func configSet(v any, segs []string, val any, del bool) any {
	if len(segs) == 0 {
		if del {
			return nil
		}
		return val
	}
	switch t := v.(type) {
	case []any:
		i, err := strconv.Atoi(segs[0])
		if err != nil || i < 0 || i >= len(t) {
			return t
		}
		if del && len(segs) == 1 {
			return append(t[:i:i], t[i+1:]...)
		}
		t[i] = configSet(t[i], segs[1:], val, del)
		return t
	default:
		m, _ := v.(map[string]any)
		if m == nil {
			m = map[string]any{}
		}
		if del && len(segs) == 1 {
			delete(m, segs[0])
			return m
		}
		m[segs[0]] = configSet(m[segs[0]], segs[1:], val, del)
		return m
	}
}

func (c *configStoreCaddy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/load":
		if f := c.beforeLoad[len(c.loads)+1]; f != nil {
			f(c)
		}
		replaced, _ := canonicalConfigJSON(c.liveJSON())
		var v any
		if err := json.Unmarshal(body, &v); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		c.loads = append(c.loads, loadEvent{replaced: replaced, body: string(body)})
		c.live = v
	case strings.HasPrefix(r.URL.Path, "/config"):
		segs := splitConfigPath(r.URL.Path)
		switch r.Method {
		case http.MethodGet:
			b, _ := json.Marshal(configGet(c.live, segs))
			_, _ = w.Write(b)
		case http.MethodDelete:
			c.live = configSet(c.live, segs, nil, true)
		default: // POST, PUT, PATCH: set or replace
			var v any
			if err := json.Unmarshal(body, &v); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			c.live = configSet(c.live, segs, v, false)
		}
	default:
		http.NotFound(w, r)
	}
}

type snap293Fixture struct {
	s     *Server
	conn  interface{ Close() error }
	sid   int64
	caddy *configStoreCaddy
	admin *models.User
}

func newSnap293Fixture(t *testing.T) *snap293Fixture {
	t.Helper()
	return newSnap293FixtureOpts(t, true)
}

// newSnap293FixtureOpts: withHost false leaves the server with no HTTP rows,
// so a layer4 save takes the layer4-only sync.
func newSnap293FixtureOpts(t *testing.T, withHost bool) *snap293Fixture {
	t.Helper()
	fake := &configStoreCaddy{beforeLoad: map[int]func(*configStoreCaddy){}}
	fake.setLive(t, snap293Live)
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	sid, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "edge", AdminURL: srv.URL, Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := models.CreateUser(conn, "admin@example.test", "x", "Admin", models.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	// Step 1 of the report: CaddyUI already manages a host.
	if withHost {
		if _, err := models.CreateProxyHost(conn, sid, 0, &models.ProxyHost{Domains: "first.example.test", ForwardScheme: "http",
			ForwardHost: "10.0.0.5", ForwardPort: 8080, Enabled: true, SSLEnabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	s := newRenderingTestServer(t, conn)
	return &snap293Fixture{s: s, conn: conn, sid: sid, caddy: fake,
		admin: &models.User{ID: adminID, Email: "admin@example.test", Role: models.RoleAdmin, IsAdmin: true}}
}

func (f *snap293Fixture) autoSnapshots(t *testing.T) []models.ConfigSnapshot {
	t.Helper()
	all, err := models.ListSnapshots(f.s.DB, f.sid, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []models.ConfigSnapshot
	for _, sn := range all {
		if sn.Source == models.SnapshotSourceAuto {
			out = append(out, sn)
		}
	}
	return out // newest first
}

// assertSnapshotBeforeFirstLoad checks the save made one auto snapshot and
// it is the config the first /load (the preview) replaced.
// A layer4 preview only replaces apps.layer4, so it keeps the external
// route; previewDropsExternal is false for it.
func (f *snap293Fixture) assertSnapshotBeforeFirstLoad(t *testing.T, wantLoads int, previewDropsExternal bool) {
	t.Helper()
	f.caddy.mu.Lock()
	loads := append([]loadEvent(nil), f.caddy.loads...)
	f.caddy.mu.Unlock()
	if len(loads) < wantLoads {
		t.Fatalf("loads = %d, want at least %d (preview + sync)", len(loads), wantLoads)
	}
	if previewDropsExternal && strings.Contains(loads[1].replaced, externalRouteHost) {
		t.Fatal("test setup: the preview /load kept the external route; the case does not reproduce #293")
	}
	snaps := f.autoSnapshots(t)
	if len(snaps) != 1 {
		t.Fatalf("auto snapshots = %d, want exactly 1 per save", len(snaps))
	}
	if !strings.Contains(snaps[0].ConfigJSON, externalRouteHost) {
		t.Fatalf("issue #293: the auto snapshot lost the route added through the Caddy API:\n%s", snaps[0].ConfigJSON)
	}
	got, _ := canonicalConfigJSON(snaps[0].ConfigJSON)
	if got != loads[0].replaced || got == loads[1].replaced {
		t.Fatalf("auto snapshot is not the config from before the first /load:\n got %s\nwant %s", got, loads[0].replaced)
	}
}

func TestIssue293SaveSnapshotsConfigBeforePreview(t *testing.T) {
	cases := []struct {
		name string
		// keepsExternal: the preview does not touch apps.http (layer4).
		keepsExternal bool
		// noHTTPRows: the server has no HTTP rows (layer4-only sync).
		noHTTPRows bool
		save       func(t *testing.T, f *snap293Fixture) *httptest.ResponseRecorder
	}{
		{"proxy host create", false, false, func(t *testing.T, f *snap293Fixture) *httptest.ResponseRecorder {
			form := url.Values{"domains": {"second.example.test"}, "forward_scheme": {"http"}, "forward_host": {"10.0.0.6"},
				"forward_port": {"8081"}, "enabled": {"on"}, "ssl_enabled": {"on"}}
			rec := httptest.NewRecorder()
			f.s.createProxyHost(rec, asUser(postForm(t, "/proxy-hosts", form), f.sid, f.admin, nil))
			return rec
		}},
		{"proxy host update", false, false, func(t *testing.T, f *snap293Fixture) *httptest.ResponseRecorder {
			hosts, err := models.ListProxyHosts(f.s.DB, f.sid, 0, true, nil)
			if err != nil || len(hosts) != 1 {
				t.Fatalf("hosts = %v, %v", hosts, err)
			}
			id := strconv.FormatInt(hosts[0].ID, 10)
			form := url.Values{"domains": {"first.example.test"}, "forward_scheme": {"http"}, "forward_host": {"10.0.0.7"},
				"forward_port": {"8082"}, "enabled": {"on"}, "ssl_enabled": {"on"}}
			rec := httptest.NewRecorder()
			f.s.updateProxyHost(rec, asUser(postForm(t, "/proxy-hosts/"+id, form), f.sid, f.admin, map[string]string{"id": id}))
			return rec
		}},
		{"redirection create", false, false, func(t *testing.T, f *snap293Fixture) *httptest.ResponseRecorder {
			form := url.Values{"domains": {"old.example.test"}, "forward_scheme": {"https"}, "forward_domain": {"new.example.test"},
				"forward_http_code": {"301"}, "enabled": {"on"}, "ssl_enabled": {"on"}}
			rec := httptest.NewRecorder()
			f.s.createRedirectionHost(rec, asUser(postForm(t, "/redirection-hosts", form), f.sid, f.admin, nil))
			return rec
		}},
		{"advanced route create", false, false, func(t *testing.T, f *snap293Fixture) *httptest.ResponseRecorder {
			form := url.Values{"label": {"adv-293"}, "enabled": {"on"},
				"json_data": {`{"match":[{"host":["adv-293.example.test"]}],"handle":[{"handler":"static_response","body":"adv"}]}`}}
			rec := httptest.NewRecorder()
			f.s.createRawRoute(rec, asUser(postForm(t, "/raw-routes", form), f.sid, f.admin, nil))
			return rec
		}},
		{"layer4 proxy create", true, false, layer4Save},
		{"layer4 proxy create, layer4-only sync", true, true, layer4Save},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSnap293FixtureOpts(t, !tc.noHTTPRows)
			rec := tc.save(t, f)
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("save: %d %s", rec.Code, rec.Body.String())
			}
			f.assertSnapshotBeforeFirstLoad(t, 2, !tc.keepsExternal)
		})
	}
}

func layer4Save(t *testing.T, f *snap293Fixture) *httptest.ResponseRecorder {
	form := url.Values{"name": {"Postgres"}, "protocol": {"tcp"}, "listen_port": {"5432"},
		"upstream_host": {"10.0.0.5"}, "upstream_port": {"5432"}, "enabled": {"on"}}
	rec := httptest.NewRecorder()
	f.s.createLayer4Proxy(rec, asUser(postForm(t, "/layer4-proxies", form), f.sid, f.admin, nil))
	return rec
}

// The live config changed between the preview and the sync: the preview's
// "before" is stale and the sync snapshots the live config it found.
func TestIssue293StalePreviewBeforeIsNotUsed(t *testing.T) {
	f := newSnap293Fixture(t)
	proxies, redirs, raws, certs, ok := f.s.serverResources(f.sid)
	if !ok {
		t.Fatal("serverResources")
	}
	if msg := f.s.validateProposedConfig(f.sid, proxies, redirs, raws, certs); msg != "" {
		t.Fatal(msg)
	}
	// Someone changes the live config after the preview.
	f.caddy.mu.Lock()
	f.caddy.live = configSet(f.caddy.live, []string{"apps", "http", "servers", "srv0", "routes"},
		[]any{map[string]any{"@id": "later", "match": []any{map[string]any{"host": []any{"later-293.example.test"}}},
			"handle": []any{map[string]any{"handler": "static_response", "body": "later"}}}}, false)
	f.caddy.mu.Unlock()
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	snaps := f.autoSnapshots(t)
	if len(snaps) != 1 {
		t.Fatalf("auto snapshots = %d, want 1", len(snaps))
	}
	if !strings.Contains(snaps[0].ConfigJSON, "later-293.example.test") || strings.Contains(snaps[0].ConfigJSON, externalRouteHost) {
		t.Fatalf("a stale preview 'before' was used; the snapshot must be the live config the sync found:\n%s", snaps[0].ConfigJSON)
	}
	if _, _, ok := f.s.previewBeforeFor(f.sid, f.caddy.liveJSON()); ok {
		t.Fatal("the stale entry was kept")
	}
}

// Two previews before one sync (a bulk action, or an apply-defaults run)
// keep the first "before"; the sync after them uses it once and forgets it.
func TestIssue293TwoPreviewsKeepFirstBefore(t *testing.T) {
	f := newSnap293Fixture(t)
	proxies, redirs, raws, certs, _ := f.s.serverResources(f.sid)
	for i := 0; i < 2; i++ {
		p := append([]models.ProxyHost(nil), proxies...)
		p = append(p, models.ProxyHost{Domains: "bulk" + strconv.Itoa(i) + ".example.test", ForwardScheme: "http",
			ForwardHost: "10.0.0.9", ForwardPort: 80, Enabled: true})
		if msg := f.s.validateProposedConfig(f.sid, p, redirs, raws, certs); msg != "" {
			t.Fatal(msg)
		}
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	f.assertSnapshotBeforeFirstLoad(t, 3, true)
	// A manual sync afterwards has no preview: it snapshots the live config.
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	snaps := f.autoSnapshots(t)
	if len(snaps) != 2 || strings.Contains(snaps[0].ConfigJSON, externalRouteHost) {
		t.Fatalf("second sync reused the preview's 'before' (%d snapshots):\n%s", len(snaps), snaps[0].ConfigJSON)
	}
}

// Automatic snapshots off: a save takes none, and the preview's "before"
// does not outlive the sync.
func TestIssue293AutoSnapshotsOff(t *testing.T) {
	f := newSnap293Fixture(t)
	if err := models.SetSetting(f.s.DB, settingAutoSnapshots, "0"); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"domains": {"second.example.test"}, "forward_scheme": {"http"}, "forward_host": {"10.0.0.6"},
		"forward_port": {"8081"}, "enabled": {"on"}, "ssl_enabled": {"on"}}
	rec := httptest.NewRecorder()
	f.s.createProxyHost(rec, asUser(postForm(t, "/proxy-hosts", form), f.sid, f.admin, nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", rec.Code, rec.Body.String())
	}
	if n := len(f.autoSnapshots(t)); n != 0 {
		t.Fatalf("auto snapshots = %d with automatic snapshots off", n)
	}
	f.s.previewBeforeMu.Lock()
	_, left := f.s.previewBefore[f.sid]
	f.s.previewBeforeMu.Unlock()
	if left {
		t.Fatal("the preview's 'before' outlived the sync")
	}
}

// Each server keeps its own "before": a preview on one server is not used by
// a sync of another.
func TestIssue293PreviewBeforeIsPerServer(t *testing.T) {
	s := &Server{}
	cur := map[string]any{"a": 1.0}
	loaded := map[string]any{"b": 2.0}
	s.recordPreviewBefore(1, cur, `{"a":1}`, loaded, false)
	if _, _, ok := s.previewBeforeFor(2, `{"b":2}`); ok {
		t.Fatal("server 2 used server 1's preview")
	}
	cfg, raw, ok := s.previewBeforeFor(1, `{ "b" : 2 }`)
	if !ok || raw != `{"a":1}` || cfg["a"] != 1.0 {
		t.Fatalf("server 1: ok=%v raw=%q cfg=%v", ok, raw, cfg)
	}
}
