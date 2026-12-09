// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/dns"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #278: DNS-01 propagation_delay / propagation_timeout.

func TestParseACMEDNSPropagationValues(t *testing.T) {
	delay := []struct {
		raw, want string
		ok        bool
	}{
		{"", "", true}, {"  ", "", true}, {"0s", "0s", true}, {"0", "0", true}, {" 1m ", "1m", true},
		{"90s", "90s", true}, {"30m", "30m", true},
		{"31m", "", false}, {"-1", "", false}, {"-5s", "", false}, {"60", "", false}, {"1 minute", "", false}, {"1d", "", false},
	}
	for _, tc := range delay {
		got, err := parseACMEDNSPropagationDelay(tc.raw)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("delay %q = %q, %v; want %q ok=%v", tc.raw, got, err, tc.want, tc.ok)
		}
	}
	timeout := []struct {
		raw, want string
		ok        bool
	}{
		{"", "", true}, {"-1", "-1", true}, {" -1 ", "-1", true}, {"10s", "10s", true}, {"10m", "10m", true}, {"1h", "1h", true},
		{"9s", "", false}, {"0s", "", false}, {"61m", "", false}, {"-2", "", false}, {"-1s", "", false}, {"600", "", false}, {"ten", "", false},
	}
	for _, tc := range timeout {
		got, err := parseACMEDNSPropagationTimeout(tc.raw)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("timeout %q = %q, %v; want %q ok=%v", tc.raw, got, err, tc.want, tc.ok)
		}
	}
}

func propagationTestServer(t *testing.T, settings map[string]string) *Server {
	t.Helper()
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	base := map[string]string{
		settingRoute53AccessKeyID:     "AKIAEXAMPLE",
		settingRoute53SecretAccessKey: "secret",
		"nc_api_user":                 "user",
		"nc_api_key":                  "key",
		"nc_client_ip":                "203.0.113.7",
		"cf_api_token":                "abcdefghijklmnopqrstuvwxyz0123456789ABCD",
	}
	for k, v := range settings {
		base[k] = v
	}
	for k, v := range base {
		if err := models.SetSetting(conn, k, v); err != nil {
			t.Fatal(err)
		}
	}
	return &Server{DB: conn}
}

func propagationTestPolicies(s *Server) []map[string]any {
	return s.buildDNSAutomationPolicies([]models.ProxyHost{
		{Domains: "r53.example.com", Enabled: true, SSLEnabled: true, DNSProvider: dns.Route53, DNSZoneID: "ZR53"},
		{Domains: "nc.example.net", Enabled: true, SSLEnabled: true, DNSProvider: dns.Namecheap},
		{Domains: "cf.example.org", Enabled: true, SSLEnabled: true, DNSProvider: dns.Cloudflare},
	}, nil, nil, nil)
}

// dnsChallengesBySubject maps each policy's first subject to its
// challenges.dns object.
func dnsChallengesBySubject(t *testing.T, policies []map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	for _, p := range policies {
		subj := p["subjects"].([]any)[0].(string)
		issuer := p["issuers"].([]any)[0].(map[string]any)
		out[subj] = issuer["challenges"].(map[string]any)["dns"].(map[string]any)
	}
	return out
}

// Blank settings write nothing: the challenge carries only the provider, so
// an existing install's generated JSON is unchanged by the upgrade.
func TestDNSPropagationUnsetLeavesPolicyUnchanged(t *testing.T) {
	s := propagationTestServer(t, nil)
	got := dnsChallengesBySubject(t, propagationTestPolicies(s))
	if len(got) != 3 {
		t.Fatalf("policies = %d, want 3", len(got))
	}
	for subj, ch := range got {
		want := 1
		if subj == "nc.example.net" {
			want = 2 // provider + the T-1238 challenge ttl
		}
		if len(ch) != want || ch["provider"] == nil {
			t.Errorf("%s challenge = %#v, want only provider (+ttl on Namecheap)", subj, ch)
		}
	}
	// Bad values written straight into the database never reach Caddy.
	s = propagationTestServer(t, map[string]string{
		settingACMEDNSPropagationDelay:              "45m",
		settingACMEDNSPropagationTimeout:            "60",
		acmeDNSPropagationTimeoutKey(dns.Namecheap): "forever",
	})
	for subj, ch := range dnsChallengesBySubject(t, propagationTestPolicies(s)) {
		if _, ok := ch["propagation_delay"]; ok {
			t.Errorf("%s: invalid stored delay emitted: %#v", subj, ch)
		}
		if _, ok := ch["propagation_timeout"]; ok {
			t.Errorf("%s: invalid stored timeout emitted: %#v", subj, ch)
		}
	}
}

// Global values reach every DNS-01 policy; a provider's own value wins field
// by field; other providers keep the global value; -1 is the JSON number -1.
func TestDNSPropagationGlobalAndPerProvider(t *testing.T) {
	s := propagationTestServer(t, map[string]string{
		settingACMEDNSResolvers:                      "1.1.1.1",
		settingACMEDNSPropagationDelay:               "15s",
		settingACMEDNSPropagationTimeout:             "5m",
		acmeDNSPropagationDelayKey(dns.Namecheap):    "1m",
		acmeDNSPropagationTimeoutKey(dns.Namecheap):  "10m",
		acmeDNSPropagationTimeoutKey(dns.Cloudflare): "-1",
	})
	got := dnsChallengesBySubject(t, propagationTestPolicies(s))
	want := map[string][2]any{
		"r53.example.com": {"15s", "5m"},
		"nc.example.net":  {"1m", "10m"},
		"cf.example.org":  {"15s", -1},
	}
	for subj, w := range want {
		ch := got[subj]
		if ch == nil {
			t.Fatalf("no policy for %s", subj)
		}
		if ch["propagation_delay"] != w[0] || ch["propagation_timeout"] != w[1] {
			t.Errorf("%s: delay %#v timeout %#v, want %#v %#v", subj, ch["propagation_delay"], ch["propagation_timeout"], w[0], w[1])
		}
		if ch["resolvers"] == nil {
			t.Errorf("%s: resolvers (#116) lost", subj)
		}
	}
	b, _ := json.Marshal(got["cf.example.org"])
	if !strings.Contains(string(b), `"propagation_timeout":-1`) {
		t.Errorf("-1 must marshal as a JSON number: %s", b)
	}
}

func TestDNSPropagationSettingsSaveIsValidatedAndAdminOnly(t *testing.T) {
	e := newSecEnv(t)
	post := func(who string, extra url.Values) int {
		form := url.Values{"settings_section": {"dns"}}
		for k, v := range extra {
			form[k] = v
		}
		return e.do(t, who, http.MethodPost, "/settings", form).Code
	}
	get := func(key string) string { return mustGetSetting(e.db, key) }
	ncDelay, ncTimeout := acmeDNSPropagationDelayKey(dns.Namecheap), acmeDNSPropagationTimeoutKey(dns.Namecheap)

	if code := post("admin", url.Values{
		settingACMEDNSPropagationDelay: {" 30s "}, settingACMEDNSPropagationTimeout: {"5m"},
		ncDelay: {"1m"}, ncTimeout: {"-1"},
	}); code != http.StatusSeeOther {
		t.Fatalf("valid save → %d", code)
	}
	if get(settingACMEDNSPropagationDelay) != "30s" || get(settingACMEDNSPropagationTimeout) != "5m" || get(ncDelay) != "1m" || get(ncTimeout) != "-1" {
		t.Fatalf("stored %q %q %q %q", get(settingACMEDNSPropagationDelay), get(settingACMEDNSPropagationTimeout), get(ncDelay), get(ncTimeout))
	}

	// Each invalid value refuses the whole save and changes nothing.
	for _, bad := range []url.Values{
		{settingACMEDNSPropagationDelay: {"2h"}, settingACMEDNSPropagationTimeout: {"7m"}},
		{settingACMEDNSPropagationTimeout: {"5"}},
		{ncTimeout: {"-1s"}, settingACMEDNSPropagationDelay: {"1s"}},
		{ncDelay: {"soon"}},
	} {
		if code := post("admin", bad); code != http.StatusBadRequest {
			t.Errorf("save %v → %d, want 400", bad, code)
		}
	}
	if get(settingACMEDNSPropagationDelay) != "30s" || get(settingACMEDNSPropagationTimeout) != "5m" || get(ncDelay) != "1m" || get(ncTimeout) != "-1" {
		t.Fatal("a refused save changed stored values")
	}
	rec := e.do(t, "admin", http.MethodPost, "/settings", url.Values{"settings_section": {"dns"}, ncDelay: {"soon"}})
	if !strings.Contains(rec.Body.String(), "Namecheap") || !strings.Contains(rec.Body.String(), "propagation delay") {
		t.Errorf("refusal does not name the provider and field: %q", rec.Body.String())
	}

	// A DNS save that does not post the fields leaves them alone; a save
	// from another Settings page cannot touch them.
	if code := post("admin", url.Values{}); code != http.StatusSeeOther {
		t.Fatalf("plain DNS save → %d", code)
	}
	if code := e.do(t, "admin", http.MethodPost, "/settings", url.Values{"settings_section": {"general"},
		settingACMEDNSPropagationDelay: {"1s"}, ncDelay: {"2s"}}).Code; code != http.StatusSeeOther {
		t.Fatalf("general save → %d", code)
	}
	if get(settingACMEDNSPropagationDelay) != "30s" || get(ncDelay) != "1m" {
		t.Fatalf("values changed by an unrelated save: %q %q", get(settingACMEDNSPropagationDelay), get(ncDelay))
	}

	// Blank clears back to Caddy's default.
	if code := post("admin", url.Values{settingACMEDNSPropagationDelay: {""}, ncTimeout: {""}}); code != http.StatusSeeOther {
		t.Fatalf("clear → %d", code)
	}
	if get(settingACMEDNSPropagationDelay) != "" || get(ncTimeout) != "" {
		t.Fatal("blank did not clear")
	}

	// Non-admins cannot set it.
	if code := post("alice", url.Values{settingACMEDNSPropagationTimeout: {"-1"}, ncDelay: {"30m"}}); code != http.StatusForbidden {
		t.Errorf("tenant save → %d, want 403", code)
	}
	if get(settingACMEDNSPropagationTimeout) != "5m" || get(ncDelay) != "1m" {
		t.Fatal("a tenant changed the propagation settings")
	}
}

func TestDNSPropagationFieldsAndDocsRender(t *testing.T) {
	e := newSecEnv(t)
	for k, v := range map[string]string{settingACMEDNSPropagationTimeout: "10m", acmeDNSPropagationDelayKey(dns.Namecheap): "1m"} {
		if err := models.SetSetting(e.db, k, v); err != nil {
			t.Fatal(err)
		}
	}
	page := e.do(t, "admin", http.MethodGet, "/settings/dns", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("settings page → %d", page.Code)
	}
	body := page.Body.String()
	for _, want := range []string{
		`name="acme_dns_propagation_delay" value=""`, `name="acme_dns_propagation_timeout" value="10m"`,
		`name="namecheap_acme_dns_propagation_delay" value="1m"`, `name="cloudflare_acme_dns_propagation_timeout" value=""`,
		"ACME DNS-01 propagation wait", "DNS-01 propagation override",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page is missing %q", want)
		}
	}
	docs := e.do(t, "admin", http.MethodGet, "/docs", nil).Body.String()
	for _, want := range []string{`id="dns-01"`, `id="dns-01-propagation"`, `href="#dns-01-propagation"`, "autosave.json", "HTTP-01"} {
		if !strings.Contains(docs, want) {
			t.Errorf("docs page is missing %q", want)
		}
	}
	for _, raw := range []string{"settings.dns.propagation.", "page.docs.dns01."} {
		if strings.Contains(body, raw) || strings.Contains(docs, raw) {
			t.Errorf("raw translation key %s… leaked", raw)
		}
	}
}

// Real Caddy: the generated policies, with every propagation form, load in
// the CaddyUI image's Caddy (stock Caddy lacks the caddy-dns modules).
func TestDNSPropagationPoliciesValidateInCaddy(t *testing.T) {
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Skip("SKIPPED: no caddy on PATH")
	}
	mods, err := exec.Command(bin, "list-modules").Output()
	if err != nil {
		t.Skip("SKIPPED: caddy list-modules failed")
	}
	for _, m := range []string{"dns.providers.route53", "dns.providers.namecheap", "dns.providers.cloudflare"} {
		if !strings.Contains(string(mods), m) {
			t.Skip("SKIPPED: the caddy on PATH lacks " + m + " — use the caddyui-caddy image's binary")
		}
	}
	for name, settings := range map[string]map[string]string{
		"unset": nil,
		"set": {
			settingACMEDNSPropagationDelay: "15s", settingACMEDNSPropagationTimeout: "5m",
			acmeDNSPropagationDelayKey(dns.Namecheap): "1m", acmeDNSPropagationTimeoutKey(dns.Namecheap): "10m",
			acmeDNSPropagationTimeoutKey(dns.Cloudflare): "-1",
		},
	} {
		s := propagationTestServer(t, settings)
		cfg := map[string]any{"apps": map[string]any{"tls": map[string]any{"automation": map[string]any{
			"policies": propagationTestPolicies(s)}}}}
		b, _ := json.Marshal(cfg)
		fn := filepath.Join(t.TempDir(), name+".json")
		if err := os.WriteFile(fn, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bin, "validate", "--config", fn).CombinedOutput(); err != nil {
			t.Errorf("%s: caddy validate: %v\n%s\n%s", name, err, out, b)
		}
	}
}
