// SPDX-License-Identifier: Apache-2.0

package server

// T-1103: the REST API's proxy-host and redirect saves and enable toggles
// try a non-admin's row on Caddy first, as the forms do and as the
// raw-route API does since T-1079, instead of answering 2xx for a row the
// sync then holds back.

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

func apiJSONRequest(t *testing.T, f *guardedFixture, method, path, body string, u *models.User, id int64) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	var params map[string]string
	if id != 0 {
		params = map[string]string{"id": strconv.FormatInt(id, 10)}
	}
	return asUser(req, f.sid, u, params)
}

func countRows(t *testing.T, f *guardedFixture, table, domain string) int {
	t.Helper()
	var n int
	if err := f.conn.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE domains = ?`, domain).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestT1103APIProxyHostPreviewed(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	f.refuseLoadContaining = []string{"refused.example.test"}
	tu, au := f.users(t)
	body := func(dom string, enabled bool) string {
		return `{"domains":"` + dom + `","forward_host":"backend.example.test","forward_port":8080,"enabled":` + strconv.FormatBool(enabled) + `}`
	}
	const path = "/api/v1/proxy-hosts"

	rec := httptest.NewRecorder()
	f.s.apiV1CreateProxyHost(rec, apiJSONRequest(t, f, http.MethodPost, path, body("refused.example.test", true), tu, 0))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tenant create of a refused host: %d %s", rec.Code, rec.Body.String())
	}
	if countRows(t, f, "proxy_hosts", "refused.example.test") != 0 {
		t.Fatal("refused host stored")
	}
	if e := f.s.syncErrorFor(f.sid); e != nil {
		t.Fatalf("refused preview left a sync error: %+v", e)
	}
	if strings.Contains(f.lastLoad, "refused.example.test") {
		t.Fatal("refused host reached the live config")
	}

	// Control: an accepted host is stored.
	rec = httptest.NewRecorder()
	f.s.apiV1CreateProxyHost(rec, apiJSONRequest(t, f, http.MethodPost, path, body("ok.example.test", true), tu, 0))
	if rec.Code != http.StatusCreated {
		t.Fatalf("tenant create of an accepted host: %d %s", rec.Code, rec.Body.String())
	}
	var id int64
	if err := f.conn.QueryRow(`SELECT id FROM proxy_hosts WHERE domains = 'ok.example.test'`).Scan(&id); err != nil {
		t.Fatal(err)
	}

	// Update to a refused host: 400, the row is unchanged.
	rec = httptest.NewRecorder()
	f.s.apiV1UpdateProxyHost(rec, apiJSONRequest(t, f, http.MethodPut, path, body("refused.example.test", true), tu, id))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tenant update to a refused host: %d %s", rec.Code, rec.Body.String())
	}
	if ph, _ := models.GetProxyHost(f.conn, id); ph == nil || ph.Domains != "ok.example.test" {
		t.Fatalf("refused update stored: %+v", ph)
	}

	// Enable toggle of a disabled host Caddy refuses: 400, stays off.
	off := f.host(f.tenantID, "refused.example.test", nil)
	off.Enabled = false
	offID, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &off)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	f.s.apiV1ToggleProxyHost(rec, apiJSONRequest(t, f, http.MethodPost, path, "", tu, offID))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tenant enable of a refused host: %d %s", rec.Code, rec.Body.String())
	}
	if ph, _ := models.GetProxyHost(f.conn, offID); ph == nil || ph.Enabled {
		t.Fatal("refused host switched on")
	}
	// Disabling is never previewed: the accepted host switches off.
	rec = httptest.NewRecorder()
	f.s.apiV1ToggleProxyHost(rec, apiJSONRequest(t, f, http.MethodPost, path, "", tu, id))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("tenant disable: %d %s", rec.Code, rec.Body.String())
	}
	// ...and switches back on (accepted preview).
	rec = httptest.NewRecorder()
	f.s.apiV1ToggleProxyHost(rec, apiJSONRequest(t, f, http.MethodPost, path, "", tu, id))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("tenant re-enable: %d %s", rec.Code, rec.Body.String())
	}

	// Administrator: not previewed; stored as before.
	rec = httptest.NewRecorder()
	f.s.apiV1CreateProxyHost(rec, apiJSONRequest(t, f, http.MethodPost, path, body("refused.example.test,adm.example.test", true), au, 0))
	if rec.Code == http.StatusBadRequest {
		t.Fatalf("admin API create was previewed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestT1103APIRedirectPreviewed(t *testing.T) {
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	f.refuseLoadContaining = []string{"refused.example.test"}
	tu, au := f.users(t)
	body := func(dom string) string {
		return `{"domains":"` + dom + `","forward_domain":"target.example.test","enabled":true}`
	}
	const path = "/api/v1/redirection-hosts"

	rec := httptest.NewRecorder()
	f.s.apiV1CreateRedirectionHost(rec, apiJSONRequest(t, f, http.MethodPost, path, body("refused.example.test"), tu, 0))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tenant create of a refused redirect: %d %s", rec.Code, rec.Body.String())
	}
	if countRows(t, f, "redirection_hosts", "refused.example.test") != 0 {
		t.Fatal("refused redirect stored")
	}

	rec = httptest.NewRecorder()
	f.s.apiV1CreateRedirectionHost(rec, apiJSONRequest(t, f, http.MethodPost, path, body("r.example.test"), tu, 0))
	if rec.Code != http.StatusCreated {
		t.Fatalf("tenant create of an accepted redirect: %d %s", rec.Code, rec.Body.String())
	}
	var id int64
	if err := f.conn.QueryRow(`SELECT id FROM redirection_hosts WHERE domains = 'r.example.test'`).Scan(&id); err != nil {
		t.Fatal(err)
	}

	rec = httptest.NewRecorder()
	f.s.apiV1UpdateRedirectionHost(rec, apiJSONRequest(t, f, http.MethodPut, path, body("refused.example.test"), tu, id))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tenant update to a refused redirect: %d %s", rec.Code, rec.Body.String())
	}
	if rh, _ := models.GetRedirectionHost(f.conn, id); rh == nil || rh.Domains != "r.example.test" {
		t.Fatalf("refused update stored: %+v", rh)
	}

	offID, err := models.CreateRedirectionHost(f.conn, f.sid, f.tenantID, &models.RedirectionHost{
		Domains: "refused.example.test", ForwardScheme: "auto", ForwardDomain: "target.example.test", ForwardHTTPCode: 301, Enabled: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	f.s.apiV1ToggleRedirectionHost(rec, apiJSONRequest(t, f, http.MethodPost, path, "", tu, offID))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tenant enable of a refused redirect: %d %s", rec.Code, rec.Body.String())
	}
	if rh, _ := models.GetRedirectionHost(f.conn, offID); rh == nil || rh.Enabled {
		t.Fatal("refused redirect switched on")
	}

	// Administrator toggle: not previewed.
	rec = httptest.NewRecorder()
	f.s.apiV1ToggleRedirectionHost(rec, apiJSONRequest(t, f, http.MethodPost, path, "", au, offID))
	if rec.Code != http.StatusOK {
		t.Fatalf("admin toggle was previewed: %d %s", rec.Code, rec.Body.String())
	}
}
