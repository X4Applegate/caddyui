// SPDX-License-Identifier: Apache-2.0

package server

// T-1032: an existing non-admin row Caddy refuses is left out of the sync
// instead of failing it for the whole server.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

func addHost(t *testing.T, f *guardedFixture, owner int64, domain string) {
	t.Helper()
	p := f.host(owner, domain, nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, owner, &p); err != nil {
		t.Fatal(err)
	}
}

func editHost(t *testing.T, f *guardedFixture, domain string) {
	t.Helper()
	var id int64
	if err := f.conn.QueryRow(`SELECT id FROM proxy_hosts WHERE domains = ?`, domain).Scan(&id); err != nil {
		t.Fatal(err)
	}
	p, err := models.GetProxyHost(f.conn, id)
	if err != nil {
		t.Fatal(err)
	}
	p.ForwardPort++
	if err := models.UpdateProxyHost(f.conn, p); err != nil {
		t.Fatal(err)
	}
}

// Rate limit: a second refused pass within the interval fails the sync as
// before instead of isolating again.
func TestIsolationRateLimited(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "a.example.test")
	addHost(t, f, f.tenantID, "b.example.test")
	f.refuseLoadContaining = []string{"a.example.test"}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	f.refuseLoadContaining = []string{"b.example.test"} // a new refusal
	before := f.loads
	if err := f.s.syncCaddy(f.sid, false); err == nil {
		t.Fatal("second refusal within the interval was isolated again")
	}
	if got := f.loads - before; got != 1 {
		t.Errorf("rate-limited sync made %d loads, want 1", got)
	}
}

func TestRefusedTenantRouteIsIsolated(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	for i := 0; i < 9; i++ {
		addHost(t, f, f.tenantID, fmt.Sprintf("t%d.example.test", i))
	}
	f.refuseLoadContaining = []string{"t6.example.test"}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("sync failed for the whole server: %v", err)
	}
	last := f.lastLoad
	if strings.Contains(last, "t6.example.test") {
		t.Fatal("refused row deployed")
	}
	for _, d := range []string{"admin.example.test", "t0.example.test", "t5.example.test", "t8.example.test"} {
		if !strings.Contains(last, d) {
			t.Errorf("%s missing from the final config", d)
		}
	}
	w := f.s.syncWarningFor(f.sid)
	if w == nil || len(w.Skipped) != 1 || w.Skipped[0].Why != caddy.GuardSkipCaddyRefused || w.Skipped[0].What != "proxy host t6.example.test" || w.Skipped[0].OwnerID != f.tenantID {
		t.Fatalf("banner: %+v", w)
	}
	for _, k := range w.Skipped {
		if strings.Contains(k.Why, "script") {
			t.Fatal("Caddy's text reached the banner")
		}
	}
	// Review r1 (security H1): the next sync leaves it out up front, with
	// no isolation checks (two loads: the sync and nothing else), and the
	// banner stays.
	before := f.loads
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if got := f.loads - before; got != 1 {
		t.Errorf("remembered refused row: %d loads, want 1 (no isolation pass)", got)
	}
	if strings.Contains(f.lastLoad, "t6.example.test") || f.s.syncWarningFor(f.sid) == nil {
		t.Error("remembered row deployed or banner cleared")
	}
	// Fixed: the owner edits the row; the next sync deploys it and clears
	// the banner.
	f.refuseLoadContaining = nil
	editHost(t, f, "t6.example.test")
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.lastLoad, "t6.example.test") || f.s.syncWarningFor(f.sid) != nil {
		t.Error("row not deployed / banner not cleared after the fix")
	}
}

// A refusal caused by an administrator's row still fails the sync, and
// nothing is left out.
func TestRefusedAdminRouteStillFails(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "t.example.test")
	f.refuseLoadContaining = []string{"admin.example.test"}
	if err := f.s.syncCaddy(f.sid, false); err == nil {
		t.Fatal("sync succeeded although Caddy refuses the admin row")
	}
	if f.lastLoad != "" {
		t.Error("a config was loaded although the refusal is the admin's")
	}
	if f.s.syncWarningFor(f.sid) != nil {
		t.Error("banner written for a failed sync")
	}
}

// The check budget: rows still untested are left out with their own reason.
func TestIsolationBudget(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	n := 40
	var bad []string
	for i := 0; i < n; i++ {
		d := fmt.Sprintf("b%02d.example.test", i)
		addHost(t, f, f.tenantID, d)
		if i%3 == 0 {
			bad = append(bad, `"`+d+`"`)
		}
	}
	f.refuseLoadContaining = bad
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if f.loads > 1+1+maxIsolationLoads+1 {
		t.Errorf("%d loads, over budget", f.loads)
	}
	w := f.s.syncWarningFor(f.sid)
	reasons := map[string]int{}
	for _, k := range w.Skipped {
		reasons[k.Why]++
	}
	if reasons[caddy.GuardSkipNotChecked] == 0 || reasons[caddy.GuardSkipCaddyRefused] == 0 {
		t.Errorf("reasons: %v", reasons)
	}
	for _, b := range bad {
		if strings.Contains(f.lastLoad, b) {
			t.Errorf("refused row %s deployed", b)
		}
	}
}

// Review r1 bug 1: the final run fails after trials were accepted: the
// config from before the sync is loaded back.
func TestIsolationRestoresOnFinalFailure(t *testing.T) {
	f := newGuardedFixture(t, true)
	f.current = `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"match":[{"host":["original.marker.test"]}]}]}}}}}`
	addHost(t, f, f.adminID, "admin.example.test")
	addHost(t, f, f.tenantID, "t0.example.test")
	addHost(t, f, f.tenantID, "t1.example.test")
	f.refuseLoadContaining = []string{"t1.example.test"}
	// Refuse everything after check 1 + bisection (loads: 1 full, 1 check1, then trials).
	orig := f.refuseLoadContaining
	n := 0
	f.refuseHook = func(b string) bool {
		n++
		if strings.Contains(b, "original.marker.test") && !strings.Contains(b, "admin.example.test") {
			return false
		}
		return n > 4 // final run refused
	}
	_ = orig
	if err := f.s.syncCaddy(f.sid, false); err == nil {
		t.Fatal("final run refused, sync reported success")
	}
	if !strings.Contains(f.lastLoad, "original.marker.test") || strings.Contains(f.lastLoad, "admin.example.test") {
		t.Fatalf("original config not restored; last accepted load: %.200s", f.lastLoad)
	}
	srv, err := models.GetCaddyServer(f.s.DB, f.sid)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := f.s.routeReference(f.sid, srv.AdminURL)
	if err != nil || len(ref.Written["srv0"]) != 1 || ref.Written["srv0"][0].Hosts != "original.marker.test" {
		t.Fatalf("route reference did not follow the rollback: %+v, %v", ref.Written, err)
	}
}
