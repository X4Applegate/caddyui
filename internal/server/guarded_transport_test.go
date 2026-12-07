// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"errors"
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
	// rejectGuardedLoad makes /load refuse a config that uses the guarded
	// transport, with stock Caddy v2.11.9's error text (T-0976 note 1).
	rejectGuardedLoad bool
	loadRejects       int
	failLoad          bool // every /load fails for an unrelated reason
	// current, when set, is the config GET /config answers (T-1011).
	current string
	// T-1032: a /load naming any of these is refused with 400; loads
	// counts every /load, lastLoad is the last one accepted.
	refuseLoadContaining []string
	loads                int
	lastLoad             string
	refuseHook           func(string) bool
}

func (f *guardedFixture) refuseLoad(b string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loads++
	if f.refuseHook != nil && f.refuseHook(b) {
		return true
	}
	for _, x := range f.refuseLoadContaining {
		if strings.Contains(b, x) {
			return true
		}
	}
	f.lastLoad = b
	return false
}

// stockCaddyUnknownTransport is what Caddy v2.11.9 without the module answers
// to a /load that uses it (captured from the real binary).
const stockCaddyUnknownTransport = `{"error":"loading config: loading new config: loading http app module: provision http: server s: setting up route handlers: route 0: loading handler modules: position 0: loading module 'reverse_proxy': provision http.handlers.reverse_proxy: loading transport: loading module 'caddyui_guarded': unknown module: http.reverse_proxy.transport.caddyui_guarded"}`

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
			f.mu.Lock()
			cur := f.current
			f.mu.Unlock()
			if r.URL.Path == "/config/" && cur != "" {
				_, _ = io.WriteString(w, cur)
				return
			}
			_, _ = io.WriteString(w, `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[]}}}}}`)
		case r.URL.Path == "/load" && f.refuseLoad(string(b)):
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"loading config: tenant-controlled text <script>"}`)
		case r.URL.Path == "/load" && f.failLoadNow():
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"loading config: loading certificates: open /certs/x.pem: no such file or directory"}`)
		case r.URL.Path == "/load" && strings.Contains(string(b), `"caddyui_guarded"`):
			f.mu.Lock()
			reject := f.rejectGuardedLoad
			if reject {
				f.loadRejects++
			} else {
				f.pushed = append(f.pushed, string(b))
			}
			f.mu.Unlock()
			if reject {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, stockCaddyUnknownTransport)
				return
			}
			_, _ = io.WriteString(w, "{}")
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
	// The probe cache is process-wide and keyed by endpoint. Another test's
	// fake Caddy that had this ephemeral port earlier may have left an entry,
	// and a stale hit makes the probe count read 0. Start this fixture clean.
	guardedProbeMu.Lock()
	delete(guardedProbeCache, fake.URL)
	delete(guardedProbeOdd, fake.URL)
	guardedProbeMu.Unlock()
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
	if f.adminID, err = models.CreateUser(conn, "admin@example.test", "x", "Admin", models.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if f.tenantID, err = models.CreateUser(conn, "tenant@example.test", "x", "Tenant", models.RoleUser); err != nil {
		t.Fatal(err)
	}
	f.s = newRenderingTestServer(t, conn)
	f.s.Caddy = caddy.New(fake.URL, "", "")
	t.Cleanup(f.s.stopGuardedRetries)
	return f
}

func (f *guardedFixture) failLoadNow() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failLoad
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
	// T-1004 reconcile: a public admin address (in the deny set for its
	// admin port only) is denied at dial time too.
	if _, err := models.CreateCaddyServer(f.conn, &models.CaddyServer{Name: "Public", AdminURL: "http://203.0.113.9:2019", Type: models.CaddyServerTypeManaged}); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(f.s.guardedDenyCIDRs(), ",")
	for _, want := range []string{"10.8.0.3", "10.8.0.4", "127.0.0.1", "203.0.113.9"} { // the fake's own admin URL is 127.0.0.1
		if !strings.Contains(got, want) {
			t.Errorf("deny_cidrs %q lacks %s", got, want)
		}
	}
}

// T-0976 review note 1: a host that goes back to stock Caddy while CaddyUI
// still has "module present" cached must not lose every route. The /load
// that Caddy refuses for the unknown transport makes the sync forget the
// cached answer, probe again and retry once on the plain transport.
func TestSyncFallsBackWhenTheGuardedModuleDisappears(t *testing.T) {
	f := newGuardedFixture(t, true)
	p := f.host(f.tenantID, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("first sync: %v", err)
	}
	cl := f.s.caddyClient()
	if present, known := guardedTransportCached(cl.AdminURL); !present || !known {
		t.Fatalf("after the first sync the cache says present=%v known=%v, want present", present, known)
	}

	// The host is redeployed with stock Caddy: the module is gone, but the
	// cached answer is still fresh.
	f.mu.Lock()
	f.modulePresent = false
	f.rejectGuardedLoad = true
	probesBefore := f.probes
	pushesBefore := len(f.pushed)
	f.mu.Unlock()

	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("sync after the module disappeared failed (every route on the host would be down): %v", err)
	}
	f.mu.Lock()
	rejects, probes, pushed := f.loadRejects, f.probes, append([]string(nil), f.pushed[pushesBefore:]...)
	f.mu.Unlock()
	if rejects != 1 {
		t.Errorf("Caddy refused %d loads, want exactly 1 (the stale one), then the retry", rejects)
	}
	if probes != probesBefore+1 {
		t.Errorf("module probed %d more times, want 1 re-probe after the refusal", probes-probesBefore)
	}
	plainLoad := false
	for _, b := range pushed {
		if strings.Contains(b, `"caddyui_guarded"`) {
			t.Fatalf("the retry still sent the guarded transport")
		}
		if strings.Contains(b, "tenant.example.test") {
			plainLoad = true
		}
	}
	if !plainLoad {
		t.Errorf("the retry did not push the tenant route on the plain transport (%d pushes)", len(pushed))
	}
	if present, known := guardedTransportCached(cl.AdminURL); present || !known {
		t.Errorf("cache after the refusal: present=%v known=%v, want the stale answer replaced by absent", present, known)
	}
	if e := f.s.syncErrorFor(f.sid); e != nil {
		t.Errorf("a sync error banner was recorded although the retry succeeded: %+v", e)
	}
	servers, _ := models.ListCaddyServers(f.conn)
	if !strings.Contains(rebindingNotes(servers)[f.sid], "DNS rebinding not guarded") {
		t.Error("the Caddy servers page does not say the server is unguarded now")
	}
	// The next sync uses the plain transport straight away.
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.loadRejects != 1 {
		t.Errorf("a later sync sent the guarded transport again (%d refusals)", f.loadRejects)
	}
}

// T-0976 review round 2 (F1): the probe decides, not the /load error. A
// load refused with text naming the module while CaddyUI's own probe still
// says "present" is the route's text echoed back (or another failure):
// the original error stands — no pin to "absent", no plain-transport
// retry. (Replaces TestSyncFallbackTrustsTheRefusedLoadOverTheProbe, which
// asserted the opposite.)
func TestSyncFallbackNeedsTheProbeToConfirmTheModuleIsGone(t *testing.T) {
	f := newGuardedFixture(t, true)
	p := f.host(f.tenantID, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.rejectGuardedLoad = true // module probe keeps answering "present"
	f.mu.Unlock()
	if err := f.s.syncCaddy(f.sid, false); err == nil {
		t.Fatal("sync succeeded: the refused load was retried on the plain transport although the probe says the module is there")
	}
	f.mu.Lock()
	rejects, pushed := f.loadRejects, append([]string(nil), f.pushed...)
	f.mu.Unlock()
	if rejects != 1 {
		t.Errorf("Caddy refused %d loads, want 1 (no retry)", rejects)
	}
	for _, b := range pushed {
		if strings.Contains(b, "tenant.example.test") && !strings.Contains(b, `"caddyui_guarded"`) {
			t.Error("a tenant route was pushed on the plain transport")
		}
	}
	if present, known := guardedTransportCached(f.s.caddyClient().AdminURL); !present || !known {
		t.Errorf("cache present=%v known=%v after a refusal the probe contradicts, want present", present, known)
	}
}

// When Caddy cannot be asked, or the probe says present, there is no
// fallback and no pin (fail closed).
func TestSyncFallbackOnlyWhenTheProbeSaysAbsent(t *testing.T) {
	s := &Server{}
	cl := caddy.New("http://127.0.0.1:1", "", "")
	plan := &guardedPlan{s: s, cl: cl}
	plan.emitted.Store(true)
	s.guardPlan.Store(plan)
	orig := guardedTransportProbe
	t.Cleanup(func() { guardedTransportProbe = orig })
	t.Cleanup(func() { guardedProbeMu.Lock(); delete(guardedProbeCache, cl.AdminURL); guardedProbeMu.Unlock() })
	missing := errors.New(stockCaddyUnknownTransport)
	for _, c := range []struct {
		present, known, want bool
	}{{false, false, false}, {true, true, false}, {false, true, true}} {
		guardedTransportProbe = func(*caddy.Client) (bool, bool, bool) { return c.present, c.known, false }
		guardedProbeMu.Lock()
		delete(guardedProbeCache, cl.AdminURL)
		guardedProbeMu.Unlock()
		_, got := s.guardedLoadError(cl, missing, missing).(*guardedModuleMissingError)
		if got != c.want {
			t.Errorf("probe present=%v known=%v: fallback=%v, want %v", c.present, c.known, got, c.want)
		}
		p, k := guardedTransportCached(cl.AdminURL)
		if c.want && (p || !k) {
			t.Errorf("confirmed absent, but the cache says present=%v known=%v", p, k)
		}
		if !c.want && k {
			t.Errorf("probe present=%v known=%v: the cache was pinned (present=%v)", c.present, c.known, p)
		}
	}
}

// The text pre-filter matches the exact module id only.
func TestGuardedModuleMissingTextIsTheExactModuleID(t *testing.T) {
	for msg, want := range map[string]bool{
		stockCaddyUnknownTransport: true,
		`{"error":"getting module named 'http.reverse_proxy.transport.caddyui_guarded': module not registered: http.reverse_proxy.transport.caddyui_guarded"}`: true,
		`unknown module: http.reverse_proxy.transport.caddyui_guarded_x`:                                                                                       false,
		`unknown module: http.reverse_proxy.transport.caddyui_guarded.x`:                                                                                       false,
		`unknown module: http.handlers.caddyui_guarded`:                                                                                                        false,
		`compiling matcher regexp unknown module caddyui_guarded(: error parsing regexp`:                                                                       false,
	} {
		if got := caddy.IsGuardedTransportMissingError(msg); got != want {
			t.Errorf("IsGuardedTransportMissingError(%q) = %v, want %v", msg, got, want)
		}
	}
}

// Another /load failure is not retried and not blamed on the module.
func TestSyncDoesNotRetryOtherLoadErrors(t *testing.T) {
	err := (&Server{}).guardedLoadError(caddy.New("http://127.0.0.1:1", "", ""), io.EOF, io.ErrUnexpectedEOF)
	if err != io.ErrUnexpectedEOF {
		t.Errorf("no plan armed: got %v", err)
	}
	s := &Server{}
	cl := caddy.New("http://127.0.0.1:1", "", "")
	plan := &guardedPlan{s: s, cl: cl}
	s.guardPlan.Store(plan)
	missing := errors.New(stockCaddyUnknownTransport)
	if _, ok := s.guardedLoadError(cl, missing, missing).(*guardedModuleMissingError); ok {
		t.Error("blamed on the module although no route was put on the guarded transport")
	}
	plan.emitted.Store(true)
	orig := guardedTransportProbe
	t.Cleanup(func() { guardedTransportProbe = orig })
	t.Cleanup(func() { guardedProbeMu.Lock(); delete(guardedProbeCache, cl.AdminURL); guardedProbeMu.Unlock() })
	guardedTransportProbe = func(*caddy.Client) (bool, bool, bool) { return false, true, false }
	if _, ok := s.guardedLoadError(cl, missing, missing).(*guardedModuleMissingError); !ok {
		t.Error("the module refusal was not recognised")
	}
	other := errors.New(`{"error":"loading config: tls: no such file or directory"}`)
	if _, ok := s.guardedLoadError(cl, other, other).(*guardedModuleMissingError); ok {
		t.Error("an unrelated load error was taken for the module refusal")
	}
}

// T-0976 review note 2: a non-admin route left out because its dials cannot
// be checked is shown on every page — to its owner and to administrators,
// never to another account — until a sync deploys it.
func TestSkippedTenantRouteIsShownAsSyncWarning(t *testing.T) {
	f := newGuardedFixture(t, true)
	other, err := models.CreateUser(f.conn, "other@example.test", "x", "Other", models.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	pp := f.host(f.tenantID, "pp.example.test", func(p *models.ProxyHost) { p.ProxyProtocol = "v2" })
	ppID, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &pp)
	if err != nil {
		t.Fatal(err)
	}
	ok := f.host(f.tenantID, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &ok); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("sync: %v", err)
	}
	w := f.s.syncWarningFor(f.sid)
	if w == nil || len(w.Skipped) != 1 {
		t.Fatalf("sync warning = %+v, want one skipped route", w)
	}
	if k := w.Skipped[0]; k.OwnerID != f.tenantID || k.What != "proxy host pp.example.test" || !strings.Contains(k.Why, "PROXY protocol") {
		t.Errorf("skipped = %+v", k)
	}

	tenant := &models.User{ID: f.tenantID, Email: "tenant@example.test", Role: models.RoleUser}
	otherU := &models.User{ID: other, Email: "other@example.test", Role: models.RoleUser}
	admin := &models.User{ID: f.adminID, Email: "admin@example.test", Role: models.RoleAdmin, IsAdmin: true}
	page := func(u *models.User) string {
		rec := httptest.NewRecorder()
		f.s.listProxyHosts(rec, asUser(httptest.NewRequest(http.MethodGet, "/proxy-hosts", nil), f.sid, u, nil))
		return rec.Body.String()
	}
	for _, c := range []struct {
		name string
		u    *models.User
		want bool
	}{{"owner", tenant, true}, {"administrator", admin, true}, {"another account", otherU, false}} {
		body := page(c.u)
		got := strings.Contains(body, "data-sync-warning=") && strings.Contains(body, "pp.example.test") &&
			strings.Contains(body, "PROXY protocol to the upstream cannot be checked")
		if got != c.want {
			t.Errorf("%s: banner with the route shown = %v, want %v", c.name, got, c.want)
		}
		if !c.want && strings.Contains(body, "pp.example.test") {
			t.Errorf("%s sees another account's hostname", c.name)
		}
	}

	// The owner removes PROXY protocol: the next sync deploys the route and
	// the notice goes away.
	pp.ID = ppID
	pp.ProxyProtocol = ""
	if err := models.UpdateProxyHost(f.conn, &pp); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if w := f.s.syncWarningFor(f.sid); w != nil {
		t.Errorf("warning still recorded after a sync that deployed every route: %+v", w)
	}
	if strings.Contains(page(tenant), "data-sync-warning=") {
		t.Error("banner still shown after the route was deployed")
	}
}

// A sync that fails keeps the last successful sync's warning: those routes
// are still not live.
func TestFailedSyncKeepsSyncWarning(t *testing.T) {
	f := newGuardedFixture(t, true)
	pp := f.host(f.tenantID, "pp.example.test", func(p *models.ProxyHost) { p.ProxyProtocol = "v1" })
	ppID, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &pp)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if f.s.syncWarningFor(f.sid) == nil {
		t.Fatal("no warning after the first sync")
	}
	// The owner fixes the route, but the sync that would deploy it fails:
	// the old route is still the one missing from Caddy.
	pp.ID = ppID
	pp.ProxyProtocol = ""
	if err := models.UpdateProxyHost(f.conn, &pp); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.failLoad = true
	f.mu.Unlock()
	if err := f.s.syncCaddy(f.sid, false); err == nil {
		t.Fatal("the sync did not fail")
	}
	if f.s.syncWarningFor(f.sid) == nil {
		t.Error("a failed sync cleared the warning, although the route is still not deployed")
	}
}

func TestTenantMaxInflightEnv(t *testing.T) {
	for v, want := range map[string]int{"": DefaultTenantMaxInflight, "0": 0, "64": 64, "-3": DefaultTenantMaxInflight, "x": DefaultTenantMaxInflight} {
		t.Setenv("CADDYUI_TENANT_MAX_INFLIGHT", v)
		if got := tenantMaxInflight(); got != want {
			t.Errorf("%q: got %d want %d", v, got, want)
		}
	}
}
