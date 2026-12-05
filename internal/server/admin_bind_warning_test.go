// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// fakeAdmin answers /config/admin like Caddy's admin endpoint: with Host
// checking on (bound to one interface) it refuses a Host that is not its
// own.
func fakeAdmin(t *testing.T, hostCheck bool, listen string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(nil)
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostCheck && r.Host != strings.TrimPrefix(srv.URL, "http://") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"host not allowed: `+r.Host+`"}`)
			return
		}
		if r.URL.Path == "/config/admin" && listen != "" {
			_, _ = io.WriteString(w, `{"listen":"`+listen+`"}`)
			return
		}
		_, _ = io.WriteString(w, `null`)
	})
	t.Cleanup(srv.Close)
	return srv
}

func TestAdminBindProbe(t *testing.T) {
	ctx := context.Background()
	if off, _, known := caddy.New(fakeAdmin(t, false, "").URL, "", "").AdminBindProbe(ctx); !off || !known {
		t.Errorf("wildcard bind (no Host check): off=%v known=%v", off, known)
	}
	if off, _, known := caddy.New(fakeAdmin(t, true, "").URL, "", "").AdminBindProbe(ctx); off || !known {
		t.Errorf("specific bind (Host check): off=%v known=%v", off, known)
	}
	if _, _, known := caddy.New("unix:///run/caddy-admin/admin.sock", "", "").AdminBindProbe(ctx); known {
		t.Errorf("unix socket: known")
	}
	if !specificAdminListen("10.8.0.2:2019") || specificAdminListen("0.0.0.0:2019") || specificAdminListen(":2019") || specificAdminListen("[::]:2019") || specificAdminListen("") {
		t.Errorf("specificAdminListen")
	}
}

func TestServersPageWarnsAboutAWildcardAdminBind(t *testing.T) {
	e := newSecEnv(t) // has non-admin accounts (alice, bob)
	wild := fakeAdmin(t, false, "0.0.0.0:2019")
	narrow := fakeAdmin(t, true, "")
	wid, _ := models.CreateCaddyServer(e.db, &models.CaddyServer{Name: "wild", AdminURL: wild.URL, Type: models.CaddyServerTypeManaged})
	nid, _ := models.CreateCaddyServer(e.db, &models.CaddyServer{Name: "narrow", AdminURL: narrow.URL, Type: models.CaddyServerTypeManaged})
	servers, _ := models.ListCaddyServers(e.db)
	w := e.s.adminBindWarnings(servers)
	if w[wid] == "" || w[nid] != "" {
		t.Errorf("warnings = %v (wild %d, narrow %d)", w, wid, nid)
	}
	rec := e.do(t, "admin", http.MethodGet, "/servers", nil)
	if !strings.Contains(rec.Body.String(), "data-admin-bind-warning") || !strings.Contains(rec.Body.String(), "SECURITY.md#hardening-the-caddy-admin-endpoint") {
		t.Errorf("servers page shows no warning (status %d)", rec.Code)
	}

	// No non-admin account: nothing to warn about.
	if _, err := e.db.Exec(`UPDATE users SET role = ? WHERE role <> ?`, models.RoleAdmin, models.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if w := e.s.adminBindWarnings(servers); len(w) != 0 {
		t.Errorf("warnings without non-admin accounts: %v", w)
	}
}
