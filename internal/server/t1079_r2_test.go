// SPDX-License-Identifier: Apache-2.0

package server

// T-1079 review round 1 (H1, M1, M2).

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

func t1079PostForm(t *testing.T, f *guardedFixture, path string, form url.Values, u *models.User, id int64) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var params map[string]string
	if id != 0 {
		params = map[string]string{"id": strconv.FormatInt(id, 10)}
	}
	return asUser(req, f.sid, u, params)
}

// H1: a non-admin's form EDIT of a proxy host and of an Advanced route
// previews the row as the owner's: on the guarded transport in the
// preview /load, as in the save's sync.
func TestT1079R2EditPreviewBuildsTenantRow(t *testing.T) {
	t.Run("proxy host", func(t *testing.T) {
		f := newGuardedFixture(t, true)
		addHost(t, f, f.adminID, "admin.example.test")
		p := f.host(f.tenantID, "tenant.example.test", nil)
		id, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p)
		if err != nil {
			t.Fatal(err)
		}
		lr := &loadRecorder{}
		f.refuseHook = lr.hook
		tu, _ := f.users(t)
		form := url.Values{"domains": {"tenant.example.test"}, "forward_scheme": {"http"}, "forward_host": {"app.example.com"}, "forward_port": {"8081"}, "enabled": {"on"}}
		rec := httptest.NewRecorder()
		f.s.updateProxyHost(rec, t1079PostForm(t, f, "/proxy-hosts/x", form, tu, id))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
		}
		loads := lr.all()
		if len(loads) < 2 {
			t.Fatalf("%d loads, want the preview and the sync", len(loads))
		}
		assertTenantRouteGuarded(t, "preview", loads[0])
		assertTenantRouteGuarded(t, "sync", loads[len(loads)-1])
	})
	t.Run("advanced route", func(t *testing.T) {
		f := newGuardedFixture(t, true)
		addHost(t, f, f.adminID, "admin.example.test")
		id, err := models.CreateRawRoute(f.conn, f.sid, f.tenantID, &models.RawRoute{Label: "x", JSONData: t1079GoodRoute, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		lr := &loadRecorder{}
		f.refuseHook = lr.hook
		tu, _ := f.users(t)
		form := url.Values{"label": {"x"}, "enabled": {"on"}, "json_data": {strings.Replace(t1079GoodRoute, "8080", "8081", 1)}}
		rec := httptest.NewRecorder()
		f.s.updateRawRoute(rec, t1079PostForm(t, f, "/raw-routes/x", form, tu, id))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
		}
		loads := lr.all()
		if len(loads) < 2 {
			t.Fatalf("%d loads, want the preview and the sync", len(loads))
		}
		assertTenantRouteGuarded(t, "preview", loads[0])
		assertTenantRouteGuarded(t, "sync", loads[len(loads)-1])
	})
	// An administrator who assigns a global row to a non-admin account in
	// the edit form: previewed as that account's, as the save's sync builds it.
	t.Run("admin assigns owner", func(t *testing.T) {
		f := newGuardedFixture(t, true)
		addHost(t, f, f.adminID, "admin.example.test")
		p := f.host(0, "tenant.example.test", nil)
		p.OwnerID = sql.NullInt64{}
		id, err := models.CreateProxyHost(f.conn, f.sid, 0, &p)
		if err != nil {
			t.Fatal(err)
		}
		lr := &loadRecorder{}
		f.refuseHook = lr.hook
		_, au := f.users(t)
		form := url.Values{"domains": {"tenant.example.test"}, "forward_scheme": {"http"}, "forward_host": {"app.example.com"}, "forward_port": {"8081"}, "enabled": {"on"}, "owner_id": {strconv.FormatInt(f.tenantID, 10)}}
		rec := httptest.NewRecorder()
		f.s.updateProxyHost(rec, t1079PostForm(t, f, "/proxy-hosts/x", form, au, id))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
		}
		loads := lr.all()
		if len(loads) < 2 {
			t.Fatalf("%d loads", len(loads))
		}
		assertTenantRouteGuarded(t, "preview", loads[0])
		assertTenantRouteGuarded(t, "sync", loads[len(loads)-1])
	})
	// Control: an administrator's own row stays an administrator's (plain
	// transport) in the preview.
	t.Run("admin row stays admin", func(t *testing.T) {
		f := newGuardedFixture(t, true)
		p := f.host(0, "tenant.example.test", nil)
		p.OwnerID = sql.NullInt64{}
		id, err := models.CreateProxyHost(f.conn, f.sid, 0, &p)
		if err != nil {
			t.Fatal(err)
		}
		lr := &loadRecorder{}
		f.refuseHook = lr.hook
		_, au := f.users(t)
		form := url.Values{"domains": {"tenant.example.test"}, "forward_scheme": {"http"}, "forward_host": {"app.example.com"}, "forward_port": {"8081"}, "enabled": {"on"}}
		rec := httptest.NewRecorder()
		f.s.updateProxyHost(rec, t1079PostForm(t, f, "/proxy-hosts/x", form, au, id))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
		}
		for _, pr := range tenantRouteTransports(t, lr.all()[0]) {
			if pr != "http(default)" {
				t.Errorf("admin row previewed on %q", pr)
			}
		}
	})
}

// H1, every kind: the preview functions build a submitted row without an
// owner as the stored row's owner's. A redirect has no transport; a stored
// non-admin redirect whose target reads {env.…} (an older version could
// store one) shows it: as the owner's row, the sync-time check neutralises
// the placeholder in the preview /load.
func TestT1079R2PreviewTakesStoredOwner(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	lr := &loadRecorder{}
	f.refuseHook = lr.hook

	p := f.host(f.tenantID, "tenant.example.test", nil)
	pid, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p)
	if err != nil {
		t.Fatal(err)
	}
	form := p
	form.ID, form.OwnerID, form.ForwardPort = pid, sql.NullInt64{}, 8082
	lr.set()
	if msg := f.s.previewProxyHostValidate(f.sid, &form); msg != "" {
		t.Fatal(msg)
	}
	assertTenantRouteGuarded(t, "proxy preview", lr.all()[0])
	if form.OwnerID.Valid {
		t.Error("the preview changed the caller's row")
	}

	// A row stored on another server (the edit form posted while another
	// server was selected) is not in this server's rows: its owner is read
	// from the database.
	other, err := models.CreateCaddyServer(f.conn, &models.CaddyServer{Name: "Other", AdminURL: "http://127.0.0.1:1", Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.conn.Exec(`UPDATE proxy_hosts SET server_id = ? WHERE id = ?`, other, pid); err != nil {
		t.Fatal(err)
	}
	lr.set()
	if msg := f.s.previewProxyHostValidate(f.sid, &form); msg != "" {
		t.Fatal(msg)
	}
	assertTenantRouteGuarded(t, "proxy preview, row on another server", lr.all()[0])

	rr := &models.RawRoute{Label: "x", JSONData: strings.Replace(t1079GoodRoute, "tenant.example.test", "raw.example.test", 1), Enabled: true}
	rid, err := models.CreateRawRoute(f.conn, f.sid, f.tenantID, rr)
	if err != nil {
		t.Fatal(err)
	}
	formRR := models.RawRoute{ID: rid, Label: "x", JSONData: t1079GoodRoute, Enabled: true}
	if _, err := f.conn.Exec(`DELETE FROM proxy_hosts WHERE id = ?`, pid); err != nil {
		t.Fatal(err)
	}
	lr.set()
	if msg := f.s.previewRawRouteValidate(f.sid, &formRR); msg != "" {
		t.Fatal(msg)
	}
	assertTenantRouteGuarded(t, "raw preview", lr.all()[0])

	rh := &models.RedirectionHost{Domains: "r.example.test", ForwardScheme: "https", ForwardDomain: "{env.T1079_SECRET}.example.test", ForwardHTTPCode: 301, Enabled: true}
	hid, err := models.CreateRedirectionHost(f.conn, f.sid, f.tenantID, rh)
	if err != nil {
		t.Fatal(err)
	}
	formRH := *rh
	formRH.ID, formRH.OwnerID = hid, sql.NullInt64{}
	lr.set()
	if msg := f.s.previewRedirectValidate(f.sid, &formRH); msg != "" {
		t.Fatal(msg)
	}
	if b := lr.all()[0]; strings.Contains(b, "{env.T1079_SECRET}") || !strings.Contains(b, "r.example.test") {
		t.Errorf("the redirect was previewed as an administrator's row (placeholder kept): %v", strings.Contains(b, "{env.T1079_SECRET}"))
	}
}

// dnsTable is a lookupIPAddrs stub whose answers a test can change.
type dnsTable struct {
	mu sync.Mutex
	m  map[string]string
}

func (d *dnsTable) set(host, ip string) {
	d.mu.Lock()
	d.m[host] = ip
	d.mu.Unlock()
}

func stubDNS(t *testing.T, m map[string]string) *dnsTable {
	t.Helper()
	d := &dnsTable{m: m}
	old := lookupIPAddrs
	lookupIPAddrs = func(_ context.Context, host string) ([]net.IPAddr, error) {
		d.mu.Lock()
		ip, ok := d.m[strings.ToLower(strings.TrimRight(host, "."))]
		d.mu.Unlock()
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		if ip == "fail" {
			return nil, errors.New("dns down")
		}
		return []net.IPAddr{{IP: net.ParseIP(ip)}}, nil
	}
	t.Cleanup(func() { lookupIPAddrs = old })
	return d
}

// M1: a row the guard held at the last accepted sync (its upstream name
// answered a blocked address) was not in that /load, so it is not counted
// as accepted. When the name flips to a public address and Caddy refuses
// the row, it is checked and left out within the full pass's interval,
// instead of failing every sync of the server.
func TestT1079R2HeldRowNotRememberedAsAccepted(t *testing.T) {
	d := stubDNS(t, map[string]string{"app.example.com": "203.0.113.5", "flip.example.test": "127.0.0.1"})
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	x := f.host(f.tenantID, "x-refused.example.test", func(p *models.ProxyHost) { p.ForwardHost = "flip.example.test" })
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &x); err != nil {
		t.Fatal(err)
	}
	f.refuseLoadContaining = []string{"x-refused.example.test"}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.lastLoad, "x-refused.example.test") || !strings.Contains(f.lastLoad, "a.example.test") {
		t.Fatal("precondition: the row with the blocked address should be held, the other deployed")
	}
	markIsolatedNow(f)
	d.set("flip.example.test", "203.0.113.9")
	f.s.nameMu.Lock()
	f.s.nameCache = map[nameKey]*nameEntry{} // the 10 s lookup cache has expired
	f.s.nameMu.Unlock()
	lr := &loadRecorder{refuse: []string{"x-refused.example.test"}}
	f.refuseHook = lr.hook
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("the held row, deployed once its name changed, failed the sync for the whole server: %v", err)
	}
	if loads := lr.all(); len(loads) < 2 || !strings.Contains(loads[0], "x-refused.example.test") {
		t.Fatalf("precondition: the sync after the flip did not try the row (%d loads)", len(loads))
	}
	if strings.Contains(f.lastLoad, "x-refused.example.test") || !strings.Contains(f.lastLoad, "a.example.test") {
		t.Fatal("wrong rows deployed")
	}
	w := f.s.syncWarningFor(f.sid)
	if w == nil || len(w.Skipped) != 1 || w.Skipped[0].What != "proxy host x-refused.example.test" {
		t.Fatalf("banner: %+v", w)
	}
}

// M2: a row enabled while the checks run (the toggle, REST and fleet paths
// write without the sync lock) is left out of the checks and of the final
// run, so no other row is blamed for it. The next sync checks it.
func TestT1079R2RowEnabledDuringChecksBlamesNobodyElse(t *testing.T) {
	f := newGuardedFixture(t, true)
	other, err := models.CreateUser(f.conn, "other@example.test", "x", "Other", models.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	addHost(t, f, f.tenantID, "b.example.test")
	addHost(t, f, f.tenantID, "bad.example.test")
	addHost(t, f, other, "late-refused.example.test")
	if _, err := f.conn.Exec(`UPDATE proxy_hosts SET enabled = 0 WHERE domains = 'late-refused.example.test'`); err != nil {
		t.Fatal(err)
	}
	n := 0
	f.refuseHook = func(b string) bool {
		n++
		if n == 2 { // check 1 of the pass: the row is enabled now
			if _, err := f.conn.Exec(`UPDATE proxy_hosts SET enabled = 1 WHERE domains = 'late-refused.example.test'`); err != nil {
				t.Error(err)
			}
		}
		return strings.Contains(b, "bad.example.test") || strings.Contains(b, "late-refused.example.test")
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if n < 4 {
		t.Fatalf("precondition: no isolation pass (%d loads)", n)
	}
	rows, err := f.conn.Query(`SELECT target FROM activity_log WHERE action IN ('sync_route_refused', 'sync_route_conflict')`)
	if err != nil {
		t.Fatal(err)
	}
	var blamed []string
	for rows.Next() {
		var k string
		_ = rows.Scan(&k)
		blamed = append(blamed, k)
	}
	_ = rows.Close()
	var badID int64
	_ = f.conn.QueryRow(`SELECT id FROM proxy_hosts WHERE domains = 'bad.example.test'`).Scan(&badID)
	if len(blamed) != 1 || blamed[0] != "proxy:"+strconv.FormatInt(badID, 10) {
		t.Errorf("rows blamed: %v, want only proxy:%d", blamed, badID)
	}
	f.s.isoMu.Lock()
	memo := f.s.refusedMemo[f.sid]
	f.s.isoMu.Unlock()
	if len(memo) != 1 {
		t.Errorf("remembered refused rows: %v, want only the bad one", memo)
	}
	for _, d := range []string{"a.example.test", "b.example.test", "admin.example.test"} {
		if !strings.Contains(f.lastLoad, d) {
			t.Errorf("%s not deployed", d)
		}
	}
	if strings.Contains(f.lastLoad, "late-refused.example.test") || strings.Contains(f.lastLoad, `"bad.example.test"`) {
		t.Error("a refused row deployed")
	}
	// The next sync (the one the toggle runs) finds the late row on its
	// own, within the interval, and the other rows stay deployed.
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("next sync: %v", err)
	}
	if strings.Contains(f.lastLoad, "late-refused.example.test") || !strings.Contains(f.lastLoad, "a.example.test") {
		t.Error("next sync: wrong rows deployed")
	}
	f.s.isoMu.Lock()
	memo = f.s.refusedMemo[f.sid]
	f.s.isoMu.Unlock()
	if len(memo) != 2 {
		t.Errorf("remembered refused rows after the next sync: %v, want the two refused rows", memo)
	}
}

// M2: an edit of a candidate while the checks run: the edited row is left
// out of the final run (its new content was not checked), nobody else is
// blamed, and the next sync deploys the edit.
func TestT1079R2RowEditedDuringChecksLeftOut(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	addHost(t, f, f.tenantID, "edited.example.test")
	addHost(t, f, f.tenantID, "bad.example.test")
	n := 0
	f.refuseHook = func(b string) bool {
		n++
		if n == 2 {
			if _, err := f.conn.Exec(`UPDATE proxy_hosts SET forward_host = 'edited-marker.example.com' WHERE domains = 'edited.example.test'`); err != nil {
				t.Error(err)
			}
		}
		return strings.Contains(b, "bad.example.test")
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.lastLoad, "edited-marker") {
		t.Error("an edit made during the checks was deployed unchecked")
	}
	var blamed int
	_ = f.conn.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action IN ('sync_route_refused', 'sync_route_conflict')`).Scan(&blamed)
	if blamed != 1 {
		t.Errorf("%d rows blamed, want 1", blamed)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.lastLoad, "edited-marker") {
		t.Error("the next sync did not deploy the edit")
	}
}

// M1: a row deployed in part at the last accepted sync (one of its routes
// was held: its upstream name answered a blocked address) is built
// differently once the name flips. It is checked, not trusted, when Caddy
// refuses the route that was held.
func TestT1079R2PartlyHeldRowIsChecked(t *testing.T) {
	d := stubDNS(t, map[string]string{"app.example.com": "203.0.113.5", "flip2.example.test": "127.0.0.1"})
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	js := `[{"match":[{"host":["p1.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"app.example.com:8080"}]}]},` +
		`{"match":[{"host":["p2-refused.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"flip2.example.test:80"}]}]}]`
	if _, err := models.CreateRawRoute(f.conn, f.sid, f.tenantID, &models.RawRoute{Label: "two", JSONData: js, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	f.refuseLoadContaining = []string{"p2-refused.example.test"}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.lastLoad, "p1.example.test") || strings.Contains(f.lastLoad, "p2-refused.example.test") {
		t.Fatal("precondition: one route of the row deployed, the one with the blocked address held")
	}
	markIsolatedNow(f)
	d.set("flip2.example.test", "203.0.113.9")
	f.s.nameMu.Lock()
	f.s.nameCache = map[nameKey]*nameEntry{}
	f.s.nameMu.Unlock()
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("the row's held route, deployed once its name changed, failed the sync for the whole server: %v", err)
	}
	if strings.Contains(f.lastLoad, "p2-refused.example.test") || !strings.Contains(f.lastLoad, "a.example.test") {
		t.Fatal("wrong rows deployed")
	}
}

// M1 / split: an accepted row edited into one Caddy refuses is checked as
// changed, within the full pass's interval.
func TestT1079R2EditedRowRefusedIsChecked(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	addHost(t, f, f.tenantID, "b.example.test")
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	markIsolatedNow(f)
	editHost(t, f, "b.example.test") // forward port 8080 -> 8081
	f.refuseLoadContaining = []string{"app.example.com:8081"}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("an edited row Caddy refuses failed the sync for the whole server: %v", err)
	}
	if strings.Contains(f.lastLoad, "b.example.test") || !strings.Contains(f.lastLoad, "a.example.test") {
		t.Fatal("wrong rows deployed")
	}
}

// M1: a row deployed with part of a route dropped (its active health check
// aims at a name that answered a blocked address) is built differently,
// with as many routes, once the name flips. It is checked, not trusted.
func TestT1079R2AlteredRowIsChecked(t *testing.T) {
	d := stubDNS(t, map[string]string{"app.example.com": "203.0.113.5", "flip3.example.test": "127.0.0.1"})
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	js := `{"match":[{"host":["hc.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"app.example.com:8080"}],` +
		`"health_checks":{"active":{"upstream":"flip3.example.test:80","uri":"/refused-hc-marker"}}}]}`
	if _, err := models.CreateRawRoute(f.conn, f.sid, f.tenantID, &models.RawRoute{Label: "hc", JSONData: js, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	f.refuseLoadContaining = []string{"refused-hc-marker"}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.lastLoad, "hc.example.test") || strings.Contains(f.lastLoad, "refused-hc-marker") {
		t.Fatal("precondition: the route deployed without its active health check")
	}
	markIsolatedNow(f)
	d.set("flip3.example.test", "203.0.113.9")
	f.s.nameMu.Lock()
	f.s.nameCache = map[nameKey]*nameEntry{}
	f.s.nameMu.Unlock()
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("the altered row, built differently once its name changed, failed the sync for the whole server: %v", err)
	}
	if strings.Contains(f.lastLoad, "refused-hc-marker") || !strings.Contains(f.lastLoad, "a.example.test") {
		t.Fatal("wrong rows deployed")
	}
}
