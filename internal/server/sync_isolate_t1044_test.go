// SPDX-License-Identifier: Apache-2.0

package server

// T-1044: follow-ups from the T-1032 reviews (conflict blame, unknown
// tenancy, guard reuse, memo expiry).

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

func setHostUpdated(t *testing.T, f *guardedFixture, domain string, at time.Time) {
	t.Helper()
	if _, err := f.conn.Exec(`UPDATE proxy_hosts SET updated_at = ? WHERE domains = ?`, at.UTC(), domain); err != nil {
		t.Fatal(err)
	}
}

// Item 1: two tenant rows Caddy refuses only together. The victim's row was
// created later (higher id) but the attacker edited theirs last: the newer
// row, the attacker's, is left out, not whichever is tested later by id.
func TestConflictLeavesOutNewerRow(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "attacker.example.test") // lower id
	addHost(t, f, f.tenantID, "victim.example.test")   // higher id
	addHost(t, f, f.tenantID, "bystander.example.test")
	now := time.Now()
	setHostUpdated(t, f, "victim.example.test", now.Add(-2*time.Hour))
	setHostUpdated(t, f, "bystander.example.test", now.Add(-90*time.Minute))
	setHostUpdated(t, f, "attacker.example.test", now.Add(-time.Hour)) // edited last
	f.refuseHook = func(b string) bool {
		return strings.Contains(b, "attacker.example.test") && strings.Contains(b, "victim.example.test")
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if !strings.Contains(f.lastLoad, "victim.example.test") {
		t.Error("the older row was left out: a newer conflicting row took it down")
	}
	if strings.Contains(f.lastLoad, "attacker.example.test") {
		t.Error("the newer conflicting row was deployed")
	}
	if !strings.Contains(f.lastLoad, "bystander.example.test") || !strings.Contains(f.lastLoad, "admin.example.test") {
		t.Error("an unrelated row was left out")
	}
	w := f.s.syncWarningFor(f.sid)
	if w == nil || len(w.Skipped) != 1 || w.Skipped[0].What != "proxy host attacker.example.test" || w.Skipped[0].Why != caddy.GuardSkipCaddyRefused {
		t.Fatalf("banner: %+v", w)
	}
	var n int
	_ = f.conn.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'sync_route_conflict'`).Scan(&n)
	if n != 1 {
		t.Errorf("sync_route_conflict activity entries = %d, want 1", n)
	}
}

// Item 1: a row Caddy refuses on its own is blamed even when it is tested
// after other rows were accepted, and an older row it does not conflict
// with stays deployed.
func TestRowRefusedAloneIsBlamed(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	addHost(t, f, f.tenantID, "bad.example.test")
	now := time.Now()
	setHostUpdated(t, f, "a.example.test", now.Add(-2*time.Hour))
	setHostUpdated(t, f, "bad.example.test", now.Add(-time.Hour))
	f.refuseLoadContaining = []string{"bad.example.test"}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.lastLoad, "bad.example.test") || !strings.Contains(f.lastLoad, "a.example.test") {
		t.Fatal("wrong row left out")
	}
	var n int
	_ = f.conn.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'sync_route_refused'`).Scan(&n)
	if n != 1 {
		t.Errorf("sync_route_refused entries = %d, want 1", n)
	}
}

// Item 2: when the users table cannot be read, tenancy is unknown and an
// administrator's row could pass for a tenant's. No row is a candidate: a
// refusal caused by the administrator's row fails the sync as before and
// nothing is left out.
func TestUsersQueryFailureRecordsNoCandidates(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "t.example.test")
	f.refuseLoadContaining = []string{"admin.example.test"}
	// The administrator's user row cannot be read (a value that does not
	// scan): the one read of the users table fails, and so does the
	// per-owner fallback, which then answers "tenant" for the administrator.
	if _, err := f.conn.Exec(`UPDATE users SET is_admin = 'x' WHERE id = ?`, f.adminID); err != nil {
		t.Fatal(err)
	}
	if f.s.newOwnerTenancy().usersKnown() || !f.s.isTenantOwner(sql.NullInt64{Int64: f.adminID, Valid: true}) {
		t.Fatal("precondition: the users table should be unreadable and the administrator taken for a tenant")
	}
	err := f.s.syncCaddy(f.sid, false)
	t.Logf("sync: err=%v loads=%d", err, f.loads)
	if err == nil {
		t.Fatal("sync succeeded: the administrator's row was isolated as a tenant's")
	}
	if strings.Contains(f.lastLoad, "t.example.test") {
		t.Error("a trial config was loaded although tenancy is unknown")
	}
	if w := f.s.syncWarningFor(f.sid); w != nil {
		t.Errorf("banner written: %+v", w)
	}
	f.s.isoMu.Lock()
	_, ran := f.s.lastIsolate[f.sid]
	f.s.isoMu.Unlock()
	if ran {
		t.Error("an isolation pass ran with unknown tenancy")
	}
}

// Item 3: an isolation pass reuses the first run's guard, so an Upstream
// Local Address host name is looked up once for the whole sync, not once per
// trial.
func TestIsolationReusesFirstGuard(t *testing.T) {
	f := newGuardedFixture(t, true)
	var lookups atomic.Int32
	orig := localAddrLookup
	localAddrLookup = func(n caddy.LocalAddrName) error {
		if n.Host == "la.example.test" {
			lookups.Add(1)
		}
		return nil
	}
	t.Cleanup(func() { localAddrLookup = orig })
	p := f.host(f.adminID, "admin.example.test", func(p *models.ProxyHost) { p.UpstreamLocalAddr = "la.example.test" })
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.adminID, &p); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"t0.example.test", "t1.example.test", "t2.example.test", "t3.example.test"} {
		addHost(t, f, f.tenantID, d)
	}
	f.refuseLoadContaining = []string{"t2.example.test"}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if f.loads < 4 {
		t.Fatalf("precondition: no isolation pass (%d loads)", f.loads)
	}
	if n := lookups.Load(); n != 1 {
		t.Errorf("Upstream Local Address looked up %d times over %d loads, want 1", n, f.loads)
	}
}

// Item 4: a remembered refusal expires. After refusedMemoTTL the row is
// tried again, and deployed when Caddy now accepts it, without an edit.
func TestRefusedMemoExpires(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	addHost(t, f, f.tenantID, "b.example.test")
	f.refuseLoadContaining = []string{"b.example.test"}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	f.refuseLoadContaining = nil // e.g. Caddy upgraded
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.lastLoad, "b.example.test") {
		t.Fatal("precondition: remembered row deployed before the memo expired")
	}
	f.s.isoMu.Lock()
	for k, m := range f.s.refusedMemo[f.sid] {
		m.at = time.Now().Add(-refusedMemoTTL - time.Minute)
		f.s.refusedMemo[f.sid][k] = m
	}
	f.s.isoMu.Unlock()
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.lastLoad, "b.example.test") {
		t.Error("expired refusal still left the row out")
	}
	if f.s.syncWarningFor(f.sid) != nil {
		t.Error("banner not cleared")
	}
}

// Item 4: deleting a server drops its remembered refusals, isolation rate
// limit and queued retry.
func TestDeleteServerForgetsIsolationState(t *testing.T) {
	f := newGuardedFixture(t, true)
	withRetryDelays(t, time.Hour)
	other, err := models.CreateCaddyServer(f.conn, &models.CaddyServer{Name: "Other", AdminURL: "http://127.0.0.1:1", Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	f.s.isoMu.Lock()
	f.s.refusedMemo = map[int64]map[string]refusedMemoEntry{other: {"proxy:1": {hash: "h", at: time.Now()}}}
	f.s.lastIsolate = map[int64]time.Time{other: time.Now()}
	f.s.isoMu.Unlock()
	f.s.noteGuardedSyncResult(other, nil, heldBack)
	req := httptest.NewRequest(http.MethodPost, "/servers/x/delete", nil)
	req = asUser(req, f.sid, &models.User{ID: f.adminID, Email: "admin@example.test", Role: models.RoleAdmin, IsAdmin: true}, map[string]string{"id": strconv.FormatInt(other, 10)})
	rec := httptest.NewRecorder()
	f.s.deleteServer(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	f.s.isoMu.Lock()
	_, memo := f.s.refusedMemo[other]
	_, last := f.s.lastIsolate[other]
	f.s.isoMu.Unlock()
	f.s.guardedRetry.mu.Lock()
	_, retry := f.s.guardedRetry.by[other]
	f.s.guardedRetry.mu.Unlock()
	if memo || last || retry {
		t.Errorf("state left for the deleted server: memo=%v lastIsolate=%v retry=%v", memo, last, retry)
	}
}

// T-1044 item 1 (second half): a non-admin's route JSON cannot carry an
// "@id" (it could clash with another config object's id and make Caddy
// refuse the server's config, or be addressed through /id/). Refused at
// sync, as at save; nothing to strip or namespace. Regression guard.
func TestTenantRouteAtIDRefused(t *testing.T) {
	f := newGuardedFixture(t, true)
	for _, js := range []string{
		`{"@id":"x1","match":[{"host":["t.example.test"]}],"handle":[{"handler":"static_response","body":"hi"}]}`,
		`{"match":[{"host":["t.example.test"]}],"handle":[{"@id":"x2","handler":"static_response","body":"hi"}]}`,
	} {
		var v any
		if err := json.Unmarshal([]byte(js), &v); err != nil {
			t.Fatal(err)
		}
		if f.s.tenantRouteViolation(v) == "" {
			t.Errorf("tenant route with @id allowed: %s", js)
		}
		if _, ok, _, _ := f.s.sanitizeTenantRouteState(f.s.newTenantGuard(false), sql.NullInt64{Int64: f.tenantID, Valid: true}, "x", v); ok {
			t.Errorf("tenant route with @id deployed at sync: %s", js)
		}
	}
}

// Item 5: the activity log holding sync_validation_failed (Caddy's text) is
// administrators' only: a non-admin sees their own actions, and never
// CaddyUI's "system" entries, even with an account named "system".
func TestSystemActivityHiddenFromNonAdmins(t *testing.T) {
	f := newGuardedFixture(t, true)
	entries := []models.Activity{
		{Actor: "system", Action: "sync_validation_failed", Detail: "caddy said: other.example.test"},
		{Actor: "System", Action: "sync_route_refused"},
		{Actor: "system", Action: "own"},
	}
	for _, u := range []*models.User{
		{ID: f.tenantID, Email: "tenant@example.test", Role: models.RoleUser},
		{ID: f.tenantID, Email: "system", Role: models.RoleUser},
	} {
		if got := f.s.activityVisibleTo(u, slices.Clone(entries)); len(got) != 0 {
			t.Errorf("%s sees %d system entries", u.Email, len(got))
		}
	}
	admin := &models.User{ID: f.adminID, Email: "admin@example.test", Role: models.RoleAdmin, IsAdmin: true}
	if got := f.s.activityVisibleTo(admin, slices.Clone(entries)); len(got) != len(entries) {
		t.Errorf("admin sees %d of %d entries", len(got), len(entries))
	}
}
