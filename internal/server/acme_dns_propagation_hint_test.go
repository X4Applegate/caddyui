// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// certmagic's wording (solvers.go) as it reaches certificate_lifecycle.error.
const sampleDNSPropagationTimeout = "[slow.example.test] solving challenges: waiting for solver *certmagic.DNS01Solver to be ready: timed out waiting for record to fully propagate; verify DNS provider configuration is correct - last error: <nil>"

func TestDNSPropagationHintFor(t *testing.T) {
	timeout := &models.CertificateLifecycleStatus{Phase: "error", Error: sampleDNSPropagationTimeout}
	if h := dnsPropagationHintFor(&models.CertificateLifecycleStatus{Phase: "error", Error: "Obtain: DNS challenge failed"}, "namecheap", true); h != nil {
		t.Fatalf("hint for an unrelated error: %#v", h)
	}
	if h := dnsPropagationHintFor(nil, "namecheap", true); h != nil {
		t.Fatalf("hint for no state: %#v", h)
	}

	h := dnsPropagationHintFor(timeout, "Namecheap", true)
	if h == nil || h.ProviderID != "namecheap" || h.ProviderName != "Namecheap" ||
		h.SettingsURL != "/settings/dns#settings-dns-provider-namecheap-propagation" || h.DocsURL != dnsPropagationDocsURL {
		t.Fatalf("admin hint with provider = %#v", h)
	}
	h = dnsPropagationHintFor(timeout, "", true)
	if h == nil || h.ProviderName != "" || h.SettingsURL != dnsPropagationGlobalSettingsURL {
		t.Fatalf("admin hint without provider = %#v", h)
	}
	h = dnsPropagationHintFor(timeout, "not-a-provider", true)
	if h == nil || h.ProviderID != "" || h.SettingsURL != dnsPropagationGlobalSettingsURL {
		t.Fatalf("admin hint with unknown provider = %#v", h)
	}
	h = dnsPropagationHintFor(timeout, "namecheap", false)
	if h == nil || h.SettingsURL != "" || h.DocsURL == "" || h.ProviderName != "Namecheap" {
		t.Fatalf("tenant hint = %#v", h)
	}
	// The JSON the certificate form reads must not carry a settings link for
	// a tenant.
	raw, _ := json.Marshal(managedCertificateServerStatus{PropagationHint: h})
	if strings.Contains(string(raw), "settings_url") || !strings.Contains(string(raw), `"propagation_hint"`) {
		t.Fatalf("tenant JSON = %s", raw)
	}
}

// T-1228: the Certificates page shows the hint under a propagation timeout.
// Administrators get the link to the provider's override on Settings → DNS;
// a tenant gets the hint text and the Setup guide link only.
func TestCertificatesPageShowsDNSPropagationHint(t *testing.T) {
	e := newSecEnv(t)
	const sid = 1
	if _, err := models.CreateProxyHost(e.db, sid, e.ids["alice"], &models.ProxyHost{
		Domains: "slow.example.test", ForwardScheme: "http", ForwardHost: "backend", ForwardPort: 8080,
		Enabled: true, SSLEnabled: true, DNSProvider: "namecheap",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateProxyHost(e.db, sid, e.ids["alice"], &models.ProxyHost{
		Domains: "fine.example.test", ForwardScheme: "http", ForwardHost: "backend", ForwardPort: 8080,
		Enabled: true, SSLEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, st := range []models.CertificateLifecycleStatus{
		{ServerID: sid, ServerName: "edge", Identifier: "slow.example.test", Phase: "error", Level: "ERROR",
			Message: "could not get certificate from issuer", Error: sampleDNSPropagationTimeout, UpdatedAt: now},
		{ServerID: sid, ServerName: "edge", Identifier: "fine.example.test", Phase: "error", Level: "ERROR",
			Message: "could not get certificate from issuer", Error: "[fine.example.test] Obtain: rate limited", UpdatedAt: now},
	} {
		if err := models.UpsertCertificateLifecycle(e.db, st); err != nil {
			t.Fatal(err)
		}
	}
	page := func(who string) string {
		t.Helper()
		rec := e.do(t, who, http.MethodGet, "/certificates", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s GET /certificates = %d", who, rec.Code)
		}
		return rec.Body.String()
	}

	admin := page("admin")
	// One affected domain, shown in the desktop table and the mobile list.
	if got := strings.Count(admin, "data-dns-propagation-hint"); got != 2 {
		t.Fatalf("admin sees %d propagation hints, want 2", got)
	}
	if !strings.Contains(admin, `href="/settings/dns#settings-dns-provider-namecheap-propagation"`) ||
		!strings.Contains(admin, "Raise the propagation timeout for Namecheap") ||
		!strings.Contains(admin, `href="/docs#dns-01-propagation"`) {
		t.Fatal("admin hint lacks the provider name, Settings link or Setup guide link")
	}

	alice := page("alice")
	if got := strings.Count(alice, "data-dns-propagation-hint"); got != 2 {
		t.Fatalf("alice sees %d propagation hints, want 2", got)
	}
	if strings.Contains(alice, "data-dns-propagation-settings") || strings.Contains(alice, "settings-dns-provider-namecheap") {
		t.Fatal("a tenant got the admin-only Settings → DNS link")
	}
	if !strings.Contains(alice, `href="/docs#dns-01-propagation"`) {
		t.Fatal("tenant hint lacks the Setup guide link")
	}
}
