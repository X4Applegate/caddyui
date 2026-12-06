// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// TestCrowdSecAppSecE2EDriver is the CaddyUI half of
// scripts/crowdsec-appsec-e2e/run.sh (issue #183): it stores one row per
// per-route combination and syncs them, through CaddyUI's own sync, into
// a real applegater/caddyui-caddy container whose CrowdSec app talks to a
// real CrowdSec LAPI with AppSec. The script then sends requests from a
// banned and a clean client address. Skipped unless the script runs it.
func TestCrowdSecAppSecE2EDriver(t *testing.T) {
	admin := os.Getenv("CADDYUI_E2E_CADDY_ADMIN")
	if admin == "" {
		t.Skip("SKIPPED: run scripts/crowdsec-appsec-e2e/run.sh")
	}
	env := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			t.Fatalf("%s is not set", k)
		}
		return v
	}
	upstreamHost, upstreamPort := env("CADDYUI_E2E_UPSTREAM_HOST"), env("CADDYUI_E2E_UPSTREAM_PORT")
	port, err := strconv.Atoi(upstreamPort)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	sid, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "e2e", AdminURL: admin, Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		settingCrowdSecEnabled:   "1",
		settingCrowdSecAPIURL:    env("CADDYUI_E2E_LAPI"),
		settingCrowdSecAPIKey:    env("CADDYUI_E2E_BOUNCER_KEY"),
		settingCrowdSecTicker:    "2s",
		settingCrowdSecStreaming: "1",
		settingCrowdSecServerIDs: strconv.FormatInt(sid, 10),
		settingCrowdSecAppSecURL: env("CADDYUI_E2E_APPSEC"),
	} {
		if err := models.SetSetting(conn, k, v); err != nil {
			t.Fatal(err)
		}
	}
	proxy := func(owner int64, domain string, skip, appsec bool) {
		t.Helper()
		// Served on :80 (Force SSL off) and on :443 with Caddy's internal CA.
		p := models.ProxyHost{Domains: domain, ForwardScheme: "http", ForwardHost: upstreamHost, ForwardPort: port,
			Enabled: true, SSLEnabled: true, InternalTLS: true, AppSecEnabled: appsec}
		id, err := models.CreateProxyHost(conn, sid, owner, &p)
		if err != nil {
			t.Fatal(err)
		}
		if skip {
			if err := models.SetProxyHostCrowdSecSkip(conn, id, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	proxy(0, "protected.e2e.test", false, false)
	proxy(0, "skipped.e2e.test", true, false)
	proxy(0, "appsec.e2e.test", false, true)
	proxy(0, "skip-appsec.e2e.test", true, true)
	for _, rd := range []struct {
		domain       string
		skip, appsec bool
	}{{"redir-protected.e2e.test", false, false}, {"redir-skipped.e2e.test", true, false}, {"redir-appsec.e2e.test", true, true}} {
		h := models.RedirectionHost{Domains: rd.domain, ForwardDomain: "target.e2e.test", ForwardHTTPCode: 301, Enabled: true, AppSecEnabled: rd.appsec}
		id, err := models.CreateRedirectionHost(conn, sid, 0, &h)
		if err != nil {
			t.Fatal(err)
		}
		if rd.skip {
			_ = models.SetRedirectionHostCrowdSecSkip(conn, id, true)
		}
	}
	for _, rr := range []struct {
		host         string
		skip, appsec bool
	}{{"raw-skipped.e2e.test", true, false}, {"raw-appsec.e2e.test", false, true}} {
		row := models.RawRoute{Label: rr.host, Enabled: true, AppSecEnabled: rr.appsec,
			JSONData: `{"match":[{"host":["` + rr.host + `"]}],"handle":[{"handler":"static_response","body":"raw ok"}],"terminal":true}`}
		id, err := models.CreateRawRoute(conn, sid, 0, &row)
		if err != nil {
			t.Fatal(err)
		}
		if rr.skip {
			_ = models.SetRawRouteCrowdSecSkip(conn, id, true)
		}
	}
	s := &Server{DB: conn, Caddy: caddy.New(admin, "", "")}
	t.Cleanup(s.stopGuardedRetries)
	if err := s.syncCaddy(sid, false); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := s.Caddy.FetchConfig()
	if err != nil {
		t.Fatal(err)
	}
	if out := os.Getenv("CADDYUI_E2E_CONFIG_OUT"); out != "" {
		b, _ := json.MarshalIndent(cfg, "", "  ")
		if err := os.WriteFile(out, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
