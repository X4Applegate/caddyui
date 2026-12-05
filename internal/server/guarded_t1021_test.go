// SPDX-License-Identifier: Apache-2.0

package server

// T-1021: follow-ups from the T-1009 round-3 and T-1011 reviews.

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/auth"
	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Item 1: the first probe gets no answer and nothing is cached: the tenant
// route is held back (not sent on plain http) and the banner names it.
func TestGuardedProbeUnknownFailsClosed(t *testing.T) {
	f := newGuardedFixture(t, true)
	orig := guardedTransportProbe
	guardedTransportProbe = func(*caddy.Client) (bool, bool, bool) { return false, false, false }
	t.Cleanup(func() { guardedTransportProbe = orig })
	p := f.host(f.tenantID, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if n := pushedMention(f, "tenant.example.test"); n != 0 {
		t.Fatalf("probe unanswered: the tenant route was pushed %d time(s) (fail open)", n)
	}
	w := f.s.syncWarningFor(f.sid)
	if w == nil || len(w.Skipped) != 1 || w.Skipped[0].Why != caddy.GuardSkipProbeUnknown {
		t.Fatalf("no 'not deployed' record for the held-back route: %+v", w)
	}
	tenant, _ := models.GetUserByID(f.conn, f.tenantID)
	if got := f.s.activeSyncWarnings([]models.CaddyServer{{ID: f.sid, Type: models.CaddyServerTypeManaged}}, tenant); len(got) != 1 {
		t.Errorf("tenant does not see the banner: %+v", got)
	}

	// The probe answers again: the next sync deploys it, guarded, and clears the banner.
	guardedTransportProbe = orig
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if pushedMention(f, "tenant.example.test") == 0 || pushedMention(f, `"caddyui_guarded"`) == 0 {
		t.Error("after the probe answered, the tenant route was not deployed on the guarded transport")
	}
	if f.s.syncWarningFor(f.sid) != nil {
		t.Error("banner not cleared after the route deployed")
	}
}

// Item 1, control: admin routes never wait on the probe.
func TestGuardedProbeUnknownKeepsAdminRoutes(t *testing.T) {
	f := newGuardedFixture(t, true)
	orig := guardedTransportProbe
	guardedTransportProbe = func(*caddy.Client) (bool, bool, bool) { return false, false, false }
	t.Cleanup(func() { guardedTransportProbe = orig })
	p := f.host(f.adminID, "admin.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.adminID, &p); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if pushedMention(f, "admin.example.test") == 0 {
		t.Error("admin route held back by an unanswered probe")
	}
}

// Item 2: the save-time check denies all of 0.0.0.0/8, as the module does.
func TestSaveTimeGuardDenies0Slash8(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "0.1.2.3", "0.255.255.255", "::ffff:0.1.2.3", "64:ff9b::1:203", "2002:0001:0203::1"} {
		if !ipBlockedForNonAdmin(net.ParseIP(s)) {
			t.Errorf("%s: not blocked", s)
		}
	}
	for _, s := range []string{"1.0.0.1", "8.8.8.8"} {
		if ipBlockedForNonAdmin(net.ParseIP(s)) {
			t.Errorf("%s: blocked", s)
		}
	}
}

// Item 4: a /load refusal that carries the FULL module id (as a tenant
// path_regexp echoed by Caddy would) passes the exact-id pre-filter; the
// fresh probe, which says present, must still stop the fallback.
func TestFullModuleIDInTenantTextDoesNotDowngrade(t *testing.T) {
	const id = "http.reverse_proxy.transport.caddyui_guarded"
	echo := `{"error":"loading config: loading new config: loading http app module: provision http: server srv0: setting up route matchers: route 0: loading matcher modules: module name 'path_regexp': provision http.matchers.path_regexp: compiling matcher regexp loading module 'caddyui_guarded': unknown module: ` + id + `(: error parsing regexp: missing closing )"}`
	if !caddy.IsGuardedTransportMissingError(echo) {
		t.Fatal("precondition: the echoed text must pass the exact-id pre-filter, else this PoC proves nothing")
	}
	f := newGuardedFixture(t, true)
	p := f.host(f.tenantID, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil { // warm: present
		t.Fatal(err)
	}
	f.mu.Lock()
	f.rejectGuardedLoad = true // refuses with the module id in its text
	f.pushed = nil
	f.mu.Unlock()
	if err := f.s.syncCaddy(f.sid, false); err == nil {
		t.Fatal("refused load reported as success")
	}
	if present, known := guardedTransportCached(f.s.caddyClient().AdminURL); !known || !present {
		t.Errorf("cache pinned present=%v known=%v after a tenant-provoked refusal", present, known)
	}
	if n := pushedMention(f, "tenant.example.test"); n != 0 {
		t.Errorf("DOWNGRADE: tenant route pushed %d time(s) on the plain transport", n)
	}
}

// Item 6: the handler itself refuses a non-admin, whatever the route group does.
func TestSetGuardedTransportHandlerRefusesNonAdmin(t *testing.T) {
	f := newGuardedFixture(t, true)
	tenant, _ := models.GetUserByID(f.conn, f.tenantID)
	r := httptest.NewRequest(http.MethodPost, "/servers/1/guarded-transport", strings.NewReader("enabled=0"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r = r.WithContext(context.WithValue(r.Context(), auth.ContextUserKey, tenant))
	w := httptest.NewRecorder()
	f.s.setGuardedTransportHandler(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("non-admin got %d", w.Code)
	}
	if f.s.guardedTransportDisabled(f.sid) {
		t.Error("non-admin turned the guarded transport off")
	}
}
