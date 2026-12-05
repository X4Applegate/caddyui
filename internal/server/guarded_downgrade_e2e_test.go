//go:build downgrade_e2e

// SPDX-License-Identifier: Apache-2.0

package server

// End-to-end check of going back to a stock Caddy image (T-1011), driven by
// scripts/guarded-downgrade-e2e.sh against real Caddy containers. Each run is
// one phase (E2E_PHASE) against the Caddy at E2E_ADMIN, with CaddyUI's
// database in E2E_DB and Caddy's /config mounted at E2E_CONFIG.

import (
	"database/sql"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

func e2eAutosave(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(os.Getenv("E2E_CONFIG"), "caddy", "autosave.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func e2eServe(t *testing.T) string {
	t.Helper()
	var last string
	for i := 0; i < 20; i++ {
		req, _ := http.NewRequest(http.MethodGet, os.Getenv("E2E_SITE"), nil)
		req.Host = "app.test"
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			last = resp.Status + " " + strings.TrimSpace(string(b))
			if resp.StatusCode == 200 {
				return last
			}
		} else {
			last = err.Error()
		}
		time.Sleep(250 * time.Millisecond)
	}
	return last
}

func TestGuardedDowngradeE2E(t *testing.T) {
	phase := os.Getenv("E2E_PHASE")
	conn, err := appdb.Open(os.Getenv("E2E_DB"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	admin := os.Getenv("E2E_ADMIN")
	var sid int64
	srvs, _ := models.ListCaddyServers(conn)
	for _, sr := range srvs {
		sid = sr.ID
	}
	if sid == 0 {
		if sid, err = models.CreateCaddyServer(conn, &models.CaddyServer{Name: "e2e", AdminURL: admin, Type: models.CaddyServerTypeManaged}); err != nil {
			t.Fatal(err)
		}
		tenant, err := models.CreateUser(conn, "tenant@example.test", "x", "Tenant", models.RoleUser)
		if err != nil {
			t.Fatal(err)
		}
		p := models.ProxyHost{Domains: "app.test", ForwardScheme: "http", ForwardHost: "backend", ForwardPort: 8080,
			Enabled: true, OwnerID: sql.NullInt64{Int64: tenant, Valid: true}}
		if _, err := models.CreateProxyHost(conn, sid, tenant, &p); err != nil {
			t.Fatal(err)
		}
	}
	s := newRenderingTestServer(t, conn)
	s.Caddy = caddy.New(admin, "", "")
	sync := func() {
		if err := s.syncCaddy(sid, false); err != nil {
			t.Fatalf("sync: %v", err)
		}
		time.Sleep(time.Second) // autosave is written after the load
	}
	switch phase {
	case "on": // caddyui-caddy: the tenant route goes on the guarded transport
		sync()
		if !strings.Contains(e2eAutosave(t), `"caddyui_guarded"`) {
			t.Fatal("autosave.json does not use the guarded transport")
		}
	case "off": // switch off + sync: no reference left
		w := guardedSwitchRequestTo(s, strconv.FormatInt(sid, 10), "0")
		if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "flash=") {
			t.Fatalf("switch off: %d %s", w.Code, w.Header().Get("Location"))
		}
		time.Sleep(time.Second)
		if strings.Contains(e2eAutosave(t), "caddyui_guarded") {
			t.Fatal("autosave.json still references caddyui_guarded after switching off")
		}
	case "reon": // back on caddyui-caddy: switch on again, guarded again
		w := guardedSwitchRequestTo(s, strconv.FormatInt(sid, 10), "1")
		if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "flash=") {
			t.Fatalf("switch on: %d %s", w.Code, w.Header().Get("Location"))
		}
		time.Sleep(time.Second)
		if !strings.Contains(e2eAutosave(t), `"caddyui_guarded"`) {
			t.Fatal("autosave.json does not use the guarded transport after switching back on")
		}
	case "resync": // a stock Caddy started from an empty config: CaddyUI redeploys
		sync()
		if strings.Contains(e2eAutosave(t), "caddyui_guarded") {
			t.Fatal("autosave.json references caddyui_guarded on a stock Caddy")
		}
	case "serve":
	default:
		t.Fatalf("unknown phase %q", phase)
	}
	got := e2eServe(t)
	t.Logf("phase %s: app.test -> %s", phase, got)
	if got != "200 OK backend-ok" {
		t.Fatalf("app.test answered %q, want 200 backend-ok", got)
	}
}
