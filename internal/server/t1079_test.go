// SPDX-License-Identifier: Apache-2.0

package server

// T-1079: a route Caddy refuses, saved by a tenant through a path that does
// not try it on Caddy first, must not fail every sync of the server until
// the next full isolation pass may run (isolationInterval).

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// loadRecorder makes the fixture refuse any /load naming one of refuse and
// records every /load body.
type loadRecorder struct {
	mu     sync.Mutex
	bodies []string
	refuse []string
}

func (lr *loadRecorder) hook(b string) bool {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	lr.bodies = append(lr.bodies, b)
	for _, x := range lr.refuse {
		if strings.Contains(b, x) {
			return true
		}
	}
	return false
}

func (lr *loadRecorder) set(refuse ...string) {
	lr.mu.Lock()
	lr.refuse = refuse
	lr.bodies = nil
	lr.mu.Unlock()
}

func (lr *loadRecorder) all() []string {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	return append([]string(nil), lr.bodies...)
}

func markIsolatedNow(f *guardedFixture) {
	f.s.isoMu.Lock()
	if f.s.lastIsolate == nil {
		f.s.lastIsolate = map[int64]time.Time{}
	}
	f.s.lastIsolate[f.sid] = time.Now()
	f.s.isoMu.Unlock()
}

// A new row Caddy refuses, saved after a full pass ran: the next sync
// leaves out just that row and deploys the rest (another tenant's edit
// included), within the rate-limit interval, and the rows Caddy accepted at
// the last sync are in every check (never taken out of the live config).
func TestT1079NewRefusedRowIsolatedWithinInterval(t *testing.T) {
	f := newGuardedFixture(t, true)
	other, err := models.CreateUser(f.conn, "other@example.test", "x", "Other", models.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	addHost(t, f, f.tenantID, "b.example.test")
	addHost(t, f, other, "o.example.test")
	lr := &loadRecorder{}
	f.refuseHook = lr.hook
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	markIsolatedNow(f) // a full pass just ran
	addHost(t, f, f.tenantID, "bad.example.test")
	editHost(t, f, "o.example.test") // another account's edit in the same window
	lr.set("bad.example.test")
	before := f.loads
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("one tenant's new refused row failed the sync for the whole server: %v", err)
	}
	if strings.Contains(f.lastLoad, "bad.example.test") {
		t.Fatal("refused row deployed")
	}
	for _, d := range []string{"admin.example.test", "a.example.test", "b.example.test", "o.example.test"} {
		if !strings.Contains(f.lastLoad, d) {
			t.Errorf("%s missing from the final config", d)
		}
	}
	for i, b := range lr.all() {
		if !strings.Contains(b, `"a.example.test"`) || !strings.Contains(b, `"b.example.test"`) {
			t.Errorf("load %d left out a row Caddy accepted at the last sync", i)
		}
	}
	if got := f.loads - before; got > 7 {
		t.Errorf("%d loads for one changed refused row", got)
	}
	w := f.s.syncWarningFor(f.sid)
	if w == nil || len(w.Skipped) != 1 || w.Skipped[0].What != "proxy host bad.example.test" || w.Skipped[0].Why != caddy.GuardSkipCaddyRefused || w.Skipped[0].OwnerID != f.tenantID {
		t.Fatalf("banner: %+v", w)
	}
	// The pass's final load is remembered as accepted, so the next new
	// refused row is found the same way, still within the interval.
	addHost(t, f, f.tenantID, "bad2.example.test")
	lr.set("bad.example.test", "bad2.example.test")
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("second new refused row: %v", err)
	}
	if strings.Contains(f.lastLoad, "bad2.example.test") || !strings.Contains(f.lastLoad, "o.example.test") {
		t.Error("wrong rows deployed after the second refused row")
	}
	for i, b := range lr.all() {
		if !strings.Contains(b, `"o.example.test"`) || !strings.Contains(b, `"a.example.test"`) {
			t.Errorf("load %d left out a row Caddy accepted at the last sync", i)
		}
	}
	// Remembered: the next sync leaves both out up front with one load.
	before = f.loads
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if got := f.loads - before; got != 1 {
		t.Errorf("remembered rows: %d loads, want 1", got)
	}
}

// When Caddy refuses the rows it accepted at the last sync too, the changed
// rows are not blamed: the full pass runs (outside the interval) and finds
// the real one; inside the interval the sync fails as before.
func TestT1079FallsBackToFullPass(t *testing.T) {
	for _, inWindow := range []bool{false, true} {
		t.Run(strconv.FormatBool(inWindow), func(t *testing.T) {
			f := newGuardedFixture(t, true)
			addHost(t, f, f.adminID, "admin.example.test")
			addHost(t, f, f.tenantID, "a.example.test")
			lr := &loadRecorder{}
			f.refuseHook = lr.hook
			if err := f.s.syncCaddy(f.sid, false); err != nil {
				t.Fatal(err)
			}
			if inWindow {
				markIsolatedNow(f)
			}
			addHost(t, f, f.tenantID, "c.example.test") // changed, innocent
			lr.set(`"a.example.test"`)                  // e.g. Caddy upgraded
			err := f.s.syncCaddy(f.sid, false)
			if inWindow {
				if err == nil {
					t.Fatal("isolated within the interval although the accepted rows are refused")
				}
				if f.s.syncWarningFor(f.sid) != nil {
					t.Error("banner written for a failed sync")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(f.lastLoad, `"a.example.test"`) || !strings.Contains(f.lastLoad, "c.example.test") {
				t.Fatal("wrong row left out")
			}
			w := f.s.syncWarningFor(f.sid)
			if w == nil || len(w.Skipped) != 1 || w.Skipped[0].What != "proxy host a.example.test" {
				t.Fatalf("banner: %+v", w)
			}
		})
	}
}

// Nothing changed since the last accepted sync: no extra check runs (the
// rate-limited path is unchanged, TestIsolationRateLimited).
func TestT1079NoChangedRowsNoExtraLoads(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	markIsolatedNow(f)
	f.refuseLoadContaining = []string{"admin.example.test"}
	before := f.loads
	if err := f.s.syncCaddy(f.sid, false); err == nil {
		t.Fatal("refused sync succeeded")
	}
	if got := f.loads - before; got != 1 {
		t.Errorf("%d loads, want 1", got)
	}
}

func rawJSONRequest(t *testing.T, f *guardedFixture, method, body string, u *models.User, id int64) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, "/api/v1/raw-routes", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	var params map[string]string
	if id != 0 {
		params = map[string]string{"id": strconv.FormatInt(id, 10)}
	}
	return asUser(req, f.sid, u, params)
}

func (f *guardedFixture) users(t *testing.T) (tenant, admin *models.User) {
	t.Helper()
	tu, err := models.GetUserByID(f.conn, f.tenantID)
	if err != nil {
		t.Fatal(err)
	}
	au, err := models.GetUserByID(f.conn, f.adminID)
	if err != nil {
		t.Fatal(err)
	}
	return tu, au
}

func countRawRoutes(t *testing.T, f *guardedFixture) int {
	t.Helper()
	var n int
	if err := f.conn.QueryRow(`SELECT COUNT(*) FROM raw_routes`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

const t1079GoodRoute = `{"match":[{"host":["tenant.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"app.example.com:8080"}]}]}`
const t1079BadRoute = `{"match":[{"host":["tenant.example.test"],"path_regexp":{"pattern":"refused-marker("}}],"handle":[{"handler":"static_response","body":"x"}]}`

// The REST API create and update of a non-admin's route try it on Caddy
// first, as the form does: a route Caddy refuses is answered 400 and not
// stored. An administrator's API save is not previewed (unchanged).
func TestT1079APISavePreviewsTenantRoute(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	f.refuseLoadContaining = []string{"refused-marker("}
	tu, au := f.users(t)
	body := func(js string) string {
		return `{"label":"x","enabled":true,"json_data":` + strconv.Quote(js) + `}`
	}

	rec := httptest.NewRecorder()
	f.s.apiV1CreateRawRoute(rec, rawJSONRequest(t, f, http.MethodPost, body(t1079BadRoute), tu, 0))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tenant create of a refused route: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "<script>") {
		t.Error("Caddy's text reached a tenant")
	}
	if n := countRawRoutes(t, f); n != 0 {
		t.Fatalf("refused route stored (%d rows)", n)
	}

	// False-positive control: an accepted route is stored, and the preview
	// built it as the tenant's (guarded), as the sync will.
	lr := &loadRecorder{refuse: []string{"refused-marker("}}
	f.refuseHook = lr.hook
	rec = httptest.NewRecorder()
	f.s.apiV1CreateRawRoute(rec, rawJSONRequest(t, f, http.MethodPost, body(t1079GoodRoute), tu, 0))
	if rec.Code != http.StatusCreated {
		t.Fatalf("tenant create of an accepted route: %d %s", rec.Code, rec.Body.String())
	}
	loads := lr.all()
	if len(loads) < 2 {
		t.Fatalf("no preview before the save's sync (%d loads)", len(loads))
	}
	assertTenantRouteGuarded(t, "sync", loads[len(loads)-1])
	assertTenantRouteGuarded(t, "preview", loads[0])
	var id int64
	if err := f.conn.QueryRow(`SELECT id FROM raw_routes`).Scan(&id); err != nil {
		t.Fatal(err)
	}

	// Update to a refused route: 400, the stored row is unchanged.
	rec = httptest.NewRecorder()
	f.s.apiV1UpdateRawRoute(rec, rawJSONRequest(t, f, http.MethodPut, body(t1079BadRoute), tu, id))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tenant update to a refused route: %d %s", rec.Code, rec.Body.String())
	}
	rr, err := models.GetRawRoute(f.conn, id)
	if err != nil || strings.Contains(rr.JSONData, "refused-marker") {
		t.Fatalf("refused update stored: %v %+v", err, rr)
	}
	// Control: an accepted update is stored.
	rec = httptest.NewRecorder()
	f.s.apiV1UpdateRawRoute(rec, rawJSONRequest(t, f, http.MethodPut, body(strings.Replace(t1079GoodRoute, "8080", "8081", 1)), tu, id))
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant update to an accepted route: %d %s", rec.Code, rec.Body.String())
	}

	// Administrator: not previewed; the API stores it as before.
	lr.set("refused-marker(")
	rec = httptest.NewRecorder()
	f.s.apiV1CreateRawRoute(rec, rawJSONRequest(t, f, http.MethodPost, body(strings.Replace(t1079BadRoute, "tenant.example.test", "adm2.example.test", 1)), au, 0))
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin API create: %d %s", rec.Code, rec.Body.String())
	}
}

// tenantRouteTransports returns the reverse_proxy transport protocols of
// every route in the config body that matches tenant.example.test.
func tenantRouteTransports(t *testing.T, body string) []string {
	t.Helper()
	var cfg any
	if err := json.Unmarshal([]byte(body), &cfg); err != nil {
		t.Fatalf("load body: %v", err)
	}
	var protos []string
	var handlers func(any)
	handlers = func(v any) {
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
				handlers(e)
			}
		case []any:
			for _, e := range x {
				handlers(e)
			}
		}
	}
	var routes func(any)
	routes = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if m, ok := x["match"]; ok {
				mb, _ := json.Marshal(m)
				if strings.Contains(string(mb), `"tenant.example.test"`) {
					handlers(x["handle"])
					return
				}
			}
			for _, e := range x {
				routes(e)
			}
		case []any:
			for _, e := range x {
				routes(e)
			}
		}
	}
	routes(cfg)
	return protos
}

// assertTenantRouteGuarded: every reverse_proxy of the route for
// tenant.example.test in the config body uses the guarded transport.
func assertTenantRouteGuarded(t *testing.T, what, body string) {
	t.Helper()
	protos := tenantRouteTransports(t, body)
	if len(protos) == 0 {
		t.Fatalf("%s: no reverse_proxy for the tenant route", what)
	}
	for _, p := range protos {
		if p != caddy.GuardedTransportProtocol {
			t.Errorf("%s: the tenant route is on transport %q, want %q (built as an administrator's row)", what, p, caddy.GuardedTransportProtocol)
		}
	}
}

// The form's create preview builds a tenant's new Advanced route as the
// tenant's (guarded), not as an owner-less administrator's row: the preview
// is a live /load (T-0965).
func TestT1079FormCreatePreviewBuildsTenantRow(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	lr := &loadRecorder{}
	f.refuseHook = lr.hook
	tu, _ := f.users(t)
	form := url.Values{"label": {"x"}, "enabled": {"on"}, "json_data": {t1079GoodRoute}}
	req := httptest.NewRequest(http.MethodPost, "/raw-routes", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = asUser(req, f.sid, tu, nil)
	rec := httptest.NewRecorder()
	f.s.createRawRoute(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	loads := lr.all()
	if len(loads) < 2 {
		t.Fatalf("%d loads, want the preview and the sync", len(loads))
	}
	assertTenantRouteGuarded(t, "sync", loads[len(loads)-1])
	assertTenantRouteGuarded(t, "preview", loads[0])
}

// Same for a proxy host created by a tenant through the form.
func TestT1079FormCreateProxyPreviewBuildsTenantRow(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	lr := &loadRecorder{}
	f.refuseHook = lr.hook
	tu, _ := f.users(t)
	form := url.Values{"domains": {"tenant.example.test"}, "forward_scheme": {"http"}, "forward_host": {"app.example.com"}, "forward_port": {"8080"}, "enabled": {"on"}}
	req := httptest.NewRequest(http.MethodPost, "/proxy-hosts", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = asUser(req, f.sid, tu, nil)
	rec := httptest.NewRecorder()
	f.s.createProxyHost(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	loads := lr.all()
	if len(loads) < 2 {
		t.Fatalf("%d loads, want the preview and the sync", len(loads))
	}
	assertTenantRouteGuarded(t, "sync", loads[len(loads)-1])
	assertTenantRouteGuarded(t, "preview", loads[0])
}

// One new refused row and nothing else changed: the sync's own load, check
// 1 (the accepted rows), the row against them, and the final load.
func TestT1079OneChangedRowLoads(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	markIsolatedNow(f)
	addHost(t, f, f.tenantID, "bad.example.test")
	f.refuseLoadContaining = []string{"bad.example.test"}
	before := f.loads
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if got := f.loads - before; got != 4 {
		t.Errorf("%d loads, want 4", got)
	}
	var n int
	_ = f.conn.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'sync_route_refused'`).Scan(&n)
	if n != 1 {
		t.Errorf("sync_route_refused entries = %d, want 1", n)
	}
}

// Only a sync's own accepted load is remembered, not a check: when the
// final load of a pass fails, the rows accepted before stay the base.
func TestT1079TrialNotRememberedAsAccepted(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	f.s.isoMu.Lock()
	want := maps.Clone(f.s.lastAccepted[f.sid])
	f.s.isoMu.Unlock()
	if len(want) != 1 {
		t.Fatalf("precondition: accepted rows %v", want)
	}
	addHost(t, f, f.tenantID, "b.example.test")
	addHost(t, f, f.tenantID, "c.example.test")
	n := 0
	var mu sync.Mutex
	f.refuseHook = func(b string) bool {
		mu.Lock()
		defer mu.Unlock()
		n++
		// Loads: the sync, check 1, b+c, b, c, then the final load.
		return strings.Contains(b, "b.example.test") || n == 6
	}
	if err := f.s.syncCaddy(f.sid, false); err == nil {
		t.Fatal("precondition: the final load was refused, the sync should fail")
	}
	f.s.isoMu.Lock()
	got := maps.Clone(f.s.lastAccepted[f.sid])
	f.s.isoMu.Unlock()
	if !maps.Equal(got, want) {
		t.Errorf("accepted rows after a failed final load = %v, want %v (a check's load was remembered)", got, want)
	}
}

// A path that does not try the row on Caddy first, here the form's bulk
// enable of a row saved disabled, reaches the same check: the sync it runs
// leaves out the row, deploys the rest and succeeds, within the full
// pass's interval. (The REST API's enable toggle used to be this path; it
// previews since T-1115, see TestT1115APIRawToggleOnPreviewed.)
func TestT1079ToggleOnOfRefusedRowIsIsolated(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	id, err := models.CreateRawRoute(f.conn, f.sid, f.tenantID, &models.RawRoute{Label: "x", JSONData: t1079BadRoute, Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	markIsolatedNow(f)
	f.refuseLoadContaining = []string{"refused-marker("}
	tu, _ := f.users(t)
	form := url.Values{"action": {"enable"}, "ids[]": {strconv.FormatInt(id, 10)}}
	req := httptest.NewRequest(http.MethodPost, "/raw-routes/bulk", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	f.s.bulkToggleRawRoutes(rec, asUser(req, f.sid, tu, nil))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("bulk enable: %d %s", rec.Code, rec.Body.String())
	}
	if rr, _ := models.GetRawRoute(f.conn, id); rr == nil || !rr.Enabled {
		t.Fatal("bulk enable did not store the row on")
	}
	if e := f.s.syncErrorFor(f.sid); e != nil {
		t.Fatalf("the toggle's sync failed for the whole server: %+v", e)
	}
	if strings.Contains(f.lastLoad, "refused-marker") || !strings.Contains(f.lastLoad, "a.example.test") {
		t.Fatal("wrong rows deployed")
	}
	w := f.s.syncWarningFor(f.sid)
	if w == nil || len(w.Skipped) != 1 || w.Skipped[0].Why != caddy.GuardSkipCaddyRefused {
		t.Fatalf("banner: %+v", w)
	}
}
