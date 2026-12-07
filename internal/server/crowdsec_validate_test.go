// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #183: the configs a sync builds for every per-route combination
// are accepted by a Caddy with the CrowdSec bouncer (`caddy validate`
// provisions every module, the crowdsec app and the appsec handler
// included). Stock Caddy has no bouncer, so this needs the
// applegater/caddyui-caddy binary:
//
//	CADDYUI_CROWDSEC_CADDY=/path/to/caddyui-caddy/caddy go test ./internal/server -run CrowdSecConfigsValidate
func TestCrowdSecConfigsValidateWithBouncerCaddy(t *testing.T) {
	bin := os.Getenv("CADDYUI_CROWDSEC_CADDY")
	if bin == "" {
		t.Skip("SKIPPED: CADDYUI_CROWDSEC_CADDY is not set; this needs a Caddy with caddy-crowdsec-bouncer (applegater/caddyui-caddy) and did NOT run")
	}
	cases := []struct {
		name     string
		settings map[string]string
	}{
		{"no AppSec", map[string]string{}},
		{"AppSec defaults", map[string]string{settingCrowdSecAppSecURL: "http://127.0.0.1:7422/"}},
		{"AppSec every option", map[string]string{
			settingCrowdSecAppSecURL: "http://127.0.0.1:7422/", settingCrowdSecAppSecMaxBody: "64",
			settingCrowdSecAppSecTimeout: "1500ms", settingCrowdSecAppSecFailOpen: "1",
			settingCrowdSecExcludePath: "/health*", settingCrowdSecExcludeHost: "default.example.test",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newCrowdSecSyncFixture(t)
			f.enableCrowdSec(t, "")
			for k, v := range tc.settings {
				if err := models.SetSetting(f.conn, k, v); err != nil {
					t.Fatal(err)
				}
			}
			n := 0
			for _, skip := range []bool{false, true} {
				for _, appsec := range []bool{false, true} {
					n++
					tag := []string{"d", "s", "a", "sa"}[n-1]
					p := models.ProxyHost{Domains: tag + "-proxy.example.test", ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 9,
						Enabled: true, SSLEnabled: true, SSLForced: skip, AppSecEnabled: appsec}
					pid, err := models.CreateProxyHost(f.conn, f.sid, 0, &p)
					if err != nil {
						t.Fatal(err)
					}
					rh := models.RedirectionHost{Domains: tag + "-redir.example.test", ForwardDomain: "example.test", Enabled: true, SSLEnabled: true, SSLForced: true, AppSecEnabled: appsec}
					rid, err := models.CreateRedirectionHost(f.conn, f.sid, 0, &rh)
					if err != nil {
						t.Fatal(err)
					}
					rr := models.RawRoute{Label: tag, Enabled: true, AppSecEnabled: appsec, Listen: map[bool]string{true: `[":17183"]`}[skip],
						JSONData: `{"match":[{"host":["` + tag + `-raw.example.test"]}],"handle":[{"handler":"static_response","body":"ok"}],"terminal":true}`}
					aid, err := models.CreateRawRoute(f.conn, f.sid, 0, &rr)
					if err != nil {
						t.Fatal(err)
					}
					if skip {
						_ = models.SetProxyHostCrowdSecSkip(f.conn, pid, true)
						_ = models.SetRedirectionHostCrowdSecSkip(f.conn, rid, true)
						_ = models.SetRawRouteCrowdSecSkip(f.conn, aid, true)
					}
				}
			}
			p := models.ProxyHost{Domains: "default.example.test", ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 9, Enabled: true, SSLEnabled: true}
			if _, err := models.CreateProxyHost(f.conn, f.sid, 0, &p); err != nil {
				t.Fatal(err)
			}
			if err := f.s.syncCaddy(f.sid, false); err != nil {
				t.Fatal(err)
			}
			cfg := f.lastLoad(t)
			b, _ := json.Marshal(cfg)
			if tc.settings[settingCrowdSecAppSecURL] != "" && !strings.Contains(string(b), `"handler":"appsec"`) {
				t.Fatal("no appsec handler in the config")
			}
			// validate must not need the real ports or the admin socket.
			cfg["admin"] = map[string]any{"disabled": true}
			b, _ = json.Marshal(cfg)
			file := filepath.Join(t.TempDir(), "caddy.json")
			if err := os.WriteFile(file, b, 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bin, "validate", "--config", file)
			cmd.Env = append(os.Environ(), "HOME="+t.TempDir(), "XDG_DATA_HOME="+t.TempDir(), "XDG_CONFIG_HOME="+t.TempDir())
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("caddy validate refused the config: %v\n%s\nconfig: %s", err, out, b)
			}
			if !strings.Contains(string(out), "Valid configuration") {
				t.Fatalf("caddy validate: %s", out)
			}
			t.Logf("caddy validate: Valid configuration (%d bytes, %d appsec handlers, %d crowdsec handlers)",
				len(b), strings.Count(string(b), `"handler":"appsec"`), strings.Count(string(b), `"handler":"crowdsec"`))
		})
	}
}
