// SPDX-License-Identifier: Apache-2.0

package server

// T-1115: the REST API's Advanced-route enable toggle and proxy-host
// maintenance toggle try a non-admin's row on Caddy first, as the proxy and
// redirect enable toggles do since T-1103.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

func TestT1115APIRawToggleOnPreviewed(t *testing.T) {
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
	f.refuseLoadContaining = []string{"refused-marker("}
	tu, au := f.users(t)

	rec := httptest.NewRecorder()
	f.s.apiV1ToggleRawRoute(rec, rawJSONRequest(t, f, http.MethodPost, "", tu, id))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tenant enable of a refused route: %d %s", rec.Code, rec.Body.String())
	}
	if rr, _ := models.GetRawRoute(f.conn, id); rr == nil || rr.Enabled {
		t.Fatal("refused route switched on")
	}
	if e := f.s.syncErrorFor(f.sid); e != nil {
		t.Fatalf("refused preview left a sync error: %+v", e)
	}
	if strings.Contains(f.lastLoad, "refused-marker") || !strings.Contains(f.lastLoad, "a.example.test") {
		t.Fatal("live config after the refused preview is wrong")
	}

	// An accepted route switches on, then off (never previewed), then on.
	okID, err := models.CreateRawRoute(f.conn, f.sid, f.tenantID, &models.RawRoute{Label: "ok",
		JSONData: `{"match":[{"host":["tenant.example.test"]}],"handle":[{"handler":"static_response","body":"ok-marker"}]}`, Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"enabled":true`, `"enabled":false`, `"enabled":true`} {
		rec = httptest.NewRecorder()
		f.s.apiV1ToggleRawRoute(rec, rawJSONRequest(t, f, http.MethodPost, "", tu, okID))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("tenant toggle of an accepted route, want %s: %d %s", want, rec.Code, rec.Body.String())
		}
	}
	if !strings.Contains(f.lastLoad, "ok-marker") {
		t.Fatal("accepted route not deployed")
	}

	// Administrator: not previewed, as before.
	rec = httptest.NewRecorder()
	f.s.apiV1ToggleRawRoute(rec, rawJSONRequest(t, f, http.MethodPost, "", au, id))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin toggle was previewed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestT1115APIMaintenanceTogglePreviewed(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	tu, au := f.users(t)
	// Saved in maintenance with an upstream Caddy refuses: the refused part
	// is not in the config while the 503 handler stands in for it.
	h := f.host(f.tenantID, "m.example.test", func(p *models.ProxyHost) {
		p.MaintenanceMode = true
		p.ForwardHost = "refused-upstream.example.test"
	})
	id, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &h)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	f.refuseLoadContaining = []string{"refused-upstream.example.test"}
	path := "/api/v1/proxy-hosts/maintenance"

	rec := httptest.NewRecorder()
	f.s.apiV1ToggleMaintenanceProxyHost(rec, apiJSONRequest(t, f, http.MethodPost, path, `{"maintenance":false}`, tu, id))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tenant maintenance off with a refused upstream: %d %s", rec.Code, rec.Body.String())
	}
	if ph, _ := models.GetProxyHost(f.conn, id); ph == nil || !ph.MaintenanceMode {
		t.Fatal("refused maintenance change stored")
	}
	if e := f.s.syncErrorFor(f.sid); e != nil {
		t.Fatalf("refused preview left a sync error: %+v", e)
	}

	// Same value: nothing new to deploy, not previewed.
	rec = httptest.NewRecorder()
	f.s.apiV1ToggleMaintenanceProxyHost(rec, apiJSONRequest(t, f, http.MethodPost, path, `{"maintenance":true}`, tu, id))
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant unchanged maintenance: %d %s", rec.Code, rec.Body.String())
	}

	// Accepted: a fixable upstream switches out of maintenance and back in.
	f.refuseLoadContaining = nil
	for _, want := range []string{`"maintenance_mode":false`, `"maintenance_mode":true`} {
		rec = httptest.NewRecorder()
		f.s.apiV1ToggleMaintenanceProxyHost(rec, apiJSONRequest(t, f, http.MethodPost, path, "", tu, id))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("tenant toggle, want %s: %d %s", want, rec.Code, rec.Body.String())
		}
	}

	// Administrator: not previewed.
	f.refuseLoadContaining = []string{"refused-upstream.example.test"}
	rec = httptest.NewRecorder()
	f.s.apiV1ToggleMaintenanceProxyHost(rec, apiJSONRequest(t, f, http.MethodPost, path, `{"maintenance":false}`, au, id))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin maintenance toggle was previewed: %d %s", rec.Code, rec.Body.String())
	}
}
