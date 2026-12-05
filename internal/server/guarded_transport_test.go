// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// guardedFixture is a Server whose Caddy is a fake admin API that answers the
// module probe as told and records every config pushed to it.
type guardedFixture struct {
	s             *Server
	conn          *sql.DB
	sid           int64
	adminID       int64
	tenantID      int64
	mu            sync.Mutex
	pushed        []string
	probes        int
	modulePresent bool
}

func newGuardedFixture(t *testing.T, modulePresent bool) *guardedFixture {
	t.Helper()
	f := &guardedFixture{modulePresent: modulePresent}
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/adapt":
			f.mu.Lock()
			if strings.Contains(string(b), "caddyui_guarded") {
				f.probes++
			}
			present := f.modulePresent
			f.mu.Unlock()
			if strings.Contains(string(b), "caddyui_guarded") && !present {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"getting module named 'http.reverse_proxy.transport.caddyui_guarded': module not registered: http.reverse_proxy.transport.caddyui_guarded"}`)
				return
			}
			_, _ = io.WriteString(w, `{"result":{}}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/config"):
			_, _ = io.WriteString(w, `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[]}}}}}`)
		default:
			if r.Method != http.MethodGet && len(b) > 0 {
				f.mu.Lock()
				f.pushed = append(f.pushed, string(b))
				f.mu.Unlock()
			}
			_, _ = io.WriteString(w, "{}")
		}
	}))
	t.Cleanup(fake.Close)
	t.Cleanup(func() {
		guardedProbeMu.Lock()
		delete(guardedProbeCache, fake.URL)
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
	if f.adminID, err = models.CreateUser(conn, "admin@example.test", "x", "Admin", models.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if f.tenantID, err = models.CreateUser(conn, "tenant@example.test", "x", "Tenant", models.RoleUser); err != nil {
		t.Fatal(err)
	}
	f.s = newRenderingTestServer(t, conn)
	f.s.Caddy = caddy.New(fake.URL, "", "")
	return f
}

func (f *guardedFixture) host(owner int64, domain string, mut func(*models.ProxyHost)) models.ProxyHost {
	p := models.ProxyHost{Domains: domain, ForwardScheme: "http", ForwardHost: "app.example.com", ForwardPort: 8080,
		Enabled: true, SSLEnabled: true, OwnerID: sql.NullInt64{Int64: owner, Valid: true}}
	if mut != nil {
		mut(&p)
	}
	return p
}

// transportsByHost maps each host in routes to the transport protocols of the
// reverse_proxy handlers in its route.
func transportsByHost(t *testing.T, routes []any) map[string][]string {
	t.Helper()
	b, _ := json.Marshal(routes)
	var rs []any
	_ = json.Unmarshal(b, &rs)
	out := map[string][]string{}
	for _, r := range rs {
		rb, _ := json.Marshal(r)
		host := ""
		for _, h := range []string{"admin.example.test", "tenant.example.test", "pp.example.test"} {
			if strings.Contains(string(rb), `"`+h+`"`) {
				host = h
			}
		}
		if host == "" {
			continue
		}
		var protos []string
		var walk func(any)
		walk = func(v any) {
			switch x := v.(type) {
			case map[string]any:
				if x["handler"] == "reverse_proxy" {
					p := "http(default)"
					if tr, ok := x["transport"].(map[string]any); ok {
						p, _ = tr["protocol"].(string)
					}
					protos = append(protos, p)
				}
				for _, e := range x {
					walk(e)
				}
			case []any:
				for _, e := range x {
					walk(e)
				}
			}
		}
		walk(r)
		out[host] = append(out[host], protos...)
	}
	return out
}

func TestGuardedTransportEmittedOnlyForTenantRoutesWhenModulePresent(t *testing.T) {
	f := newGuardedFixture(t, true)
	proxies := []models.ProxyHost{
		f.host(f.adminID, "admin.example.test", nil),
		f.host(f.tenantID, "tenant.example.test", nil),
	}
	done := f.s.beginGuardedSync(f.s.caddyClient())
	got := transportsByHost(t, f.s.buildMergedRoutes(proxies, nil, nil))
	done()
	if len(got["tenant.example.test"]) == 0 {
		t.Fatalf("tenant route missing: %v", got)
	}
	for _, p := range got["tenant.example.test"] {
		if p != caddy.GuardedTransportProtocol {
			t.Errorf("tenant reverse_proxy transport = %q, want %q", p, caddy.GuardedTransportProtocol)
		}
	}
	for _, p := range got["admin.example.test"] {
		if p == caddy.GuardedTransportProtocol {
			t.Errorf("admin route got the guarded transport; admin routes keep plain http")
		}
	}
	// Disarmed after the sync: a later build leaves transports alone.
	after := transportsByHost(t, f.s.buildMergedRoutes(proxies, nil, nil))
	for _, p := range after["tenant.example.test"] {
		if p == caddy.GuardedTransportProtocol {
			t.Error("the guarded plan outlived its sync")
		}
	}
}

func TestGuardedTransportNotEmittedOnStockCaddy(t *testing.T) {
	f := newGuardedFixture(t, false)
	proxies := []models.ProxyHost{f.host(f.tenantID, "tenant.example.test", nil)}
	done := f.s.beginGuardedSync(f.s.caddyClient())
	got := transportsByHost(t, f.s.buildMergedRoutes(proxies, nil, nil))
	done()
	if len(got["tenant.example.test"]) == 0 {
		t.Fatalf("tenant route missing on stock Caddy: %v", got)
	}
	for _, p := range got["tenant.example.test"] {
		if p == caddy.GuardedTransportProtocol {
			t.Fatal("guarded transport emitted to a Caddy without the module: the whole load would fail")
		}
	}
	servers, _ := models.ListCaddyServers(f.conn)
	notes := rebindingNotes(servers)
	if !strings.Contains(notes[f.sid], "DNS rebinding not guarded") {
		t.Errorf("no UI note for the stock Caddy: %v", notes)
	}
	rec := httptest.NewRecorder()
	f.s.listServersPage(rec, asUser(httptest.NewRequest(http.MethodGet, "/servers", nil), f.sid, &models.User{ID: f.adminID, Email: "admin@example.test", Role: models.RoleAdmin, IsAdmin: true}, nil))
	if !strings.Contains(rec.Body.String(), "stock Caddy: DNS rebinding not guarded") {
		t.Errorf("servers page does not show the note (status %d)", rec.Code)
	}
}

func TestGuardedTransportNoNoteWhenModulePresent(t *testing.T) {
	f := newGuardedFixture(t, true)
	done := f.s.beginGuardedSync(f.s.caddyClient())
	f.s.buildMergedRoutes([]models.ProxyHost{f.host(f.tenantID, "tenant.example.test", nil)}, nil, nil)
	done()
	servers, _ := models.ListCaddyServers(f.conn)
	if n := rebindingNotes(servers); len(n) != 0 {
		t.Errorf("note shown although the module is present: %v", n)
	}
}

func TestGuardedTransportSkipsUnguardableTenantRoute(t *testing.T) {
	f := newGuardedFixture(t, true)
	proxies := []models.ProxyHost{
		f.host(f.tenantID, "pp.example.test", func(p *models.ProxyHost) { p.ProxyProtocol = "v2" }),
		f.host(f.tenantID, "tenant.example.test", nil),
		f.host(f.adminID, "admin.example.test", func(p *models.ProxyHost) { p.ProxyProtocol = "v2" }),
	}
	done := f.s.beginGuardedSync(f.s.caddyClient())
	got := transportsByHost(t, f.s.buildMergedRoutes(proxies, nil, nil))
	done()
	if _, ok := got["pp.example.test"]; ok {
		t.Error("a non-admin route using PROXY protocol was deployed although its dials cannot be checked")
	}
	if len(got["tenant.example.test"]) == 0 {
		t.Error("one unguardable route took another tenant route down with it")
	}
	if len(got["admin.example.test"]) == 0 {
		t.Error("an admin route with PROXY protocol was skipped; admin routes are not guarded")
	}
}

func TestSyncPushesGuardedTransportAndCachesProbe(t *testing.T) {
	f := newGuardedFixture(t, true)
	p := f.host(f.tenantID, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := f.s.syncCaddy(f.sid, false); err != nil {
			t.Fatalf("sync %d: %v", i, err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.probes != 1 {
		t.Errorf("module probed %d times over two syncs, want 1 (cached)", f.probes)
	}
	found := false
	for _, b := range f.pushed {
		if strings.Contains(b, `"protocol":"caddyui_guarded"`) {
			found = true
		}
	}
	if !found {
		t.Errorf("no pushed config carries the guarded transport (%d pushes)", len(f.pushed))
	}
	if f.s.guardPlan.Load() != nil {
		t.Error("guard plan still armed after the sync")
	}
}

func TestGuardedSyncDoesNotProbeWithoutTenantRoutes(t *testing.T) {
	f := newGuardedFixture(t, true)
	done := f.s.beginGuardedSync(f.s.caddyClient())
	f.s.buildMergedRoutes([]models.ProxyHost{f.host(f.adminID, "admin.example.test", nil)}, nil, nil)
	done()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.probes != 0 {
		t.Errorf("module probed %d times for an admin-only server, want 0", f.probes)
	}
}

func TestGuardedDenyCIDRsIncludeAdminEndpoints(t *testing.T) {
	f := newGuardedFixture(t, true)
	if _, err := models.CreateCaddyServer(f.conn, &models.CaddyServer{Name: "Node", AdminURL: "http://10.8.0.3:2019", Type: models.CaddyServerTypeManaged}); err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateCaddyServer(f.conn, &models.CaddyServer{Name: "Mapped", AdminURL: "http://[::ffff:10.8.0.4]:2019", Type: models.CaddyServerTypeManaged}); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(f.s.guardedDenyCIDRs(), ",")
	for _, want := range []string{"10.8.0.3", "10.8.0.4", "127.0.0.1"} { // the fake's own admin URL is 127.0.0.1
		if !strings.Contains(got, want) {
			t.Errorf("deny_cidrs %q lacks %s", got, want)
		}
	}
}
