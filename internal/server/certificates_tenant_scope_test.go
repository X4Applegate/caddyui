// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1039: the Certificates page's auto-managed list (and its P-256 badge and
// "checked … ago" time) shows only rows the viewer can see. It was built
// from every tenant's proxy hosts, redirects and Advanced routes, so a
// user-role account saw other tenants' domain names. Certificate usage is
// still worked out against every row, without naming any of them.
func TestCertificatesPageAutoDomainsScopedToViewer(t *testing.T) {
	e := newSecEnv(t)
	const sid = 1
	ssl := func(owner int64, domain string, certID int64) {
		t.Helper()
		if _, err := models.CreateProxyHost(e.db, sid, owner, &models.ProxyHost{Domains: domain, ForwardScheme: "http", ForwardHost: "backend", ForwardPort: 8080, Enabled: true, SSLEnabled: true, CertificateID: certID}); err != nil {
			t.Fatal(err)
		}
	}
	shared, err := models.CreateCertificate(e.db, sid, 0, &models.Certificate{
		Name: "SharedGlobalCert", Source: "pem",
		CertPEM: "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----",
		KeyPEM:  "-----BEGIN PRIVATE KEY-----\nY\n-----END PRIVATE KEY-----",
	})
	if err != nil {
		t.Fatal(err)
	}
	ssl(e.ids["alice"], "alice-own.example.test", 0)
	ssl(e.ids["bob"], "bob-secret-ph.example.test", 0)
	ssl(e.ids["bob"], "bob-certhost.example.test", shared) // the only use of the global certificate
	ssl(0, "admin-global.example.test", 0)
	if _, err := models.CreateRedirectionHost(e.db, sid, e.ids["bob"], &models.RedirectionHost{Domains: "bob-secret-rd.example.test", ForwardDomain: "dest.test", ForwardScheme: "auto", ForwardHTTPCode: 301, Enabled: true, SSLEnabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateRawRoute(e.db, sid, e.ids["bob"], &models.RawRoute{Label: "bob-rr", Enabled: true,
		JSONData: `{"match":[{"host":["bob-secret-rr.example.test"]}],"handle":[{"handler":"static_response","status_code":200}]}`}); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-3 * time.Minute).UTC()
	if err := e.s.storeManagedChainProbes(sid, map[string]managedChainResult{
		"alice-own.example.test":     {P256CAs: []string{"Test P-256 CA"}, CheckedAt: at},
		"bob-secret-ph.example.test": {P256CAs: []string{"Test P-256 CA"}, CheckedAt: at},
		"bob-secret-rd.example.test": {P256CAs: []string{"Test P-256 CA"}, CheckedAt: at},
	}); err != nil {
		t.Fatal(err)
	}
	others := []string{"bob-secret-ph", "bob-secret-rd", "bob-secret-rr", "bob-certhost", "admin-global"}

	page := func(who, path string) string {
		t.Helper()
		rec := e.do(t, who, http.MethodGet, path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s GET %s = %d", who, path, rec.Code)
		}
		return rec.Body.String()
	}

	alice := page("alice", "/certificates")
	if !strings.Contains(alice, "alice-own.example.test") {
		t.Fatal("alice's own auto-managed domain is missing")
	}
	for _, n := range others {
		if strings.Contains(alice, n) {
			t.Errorf("alice's Certificates page names %s", n)
		}
	}
	// One P-256 badge: alice's own domain (desktop table + mobile list).
	if got := strings.Count(alice, "data-p256-ca"); got != 2 {
		t.Errorf("alice sees %d P-256 badges, want 2 (her one domain, two layouts)", got)
	}
	// Usage still counts bob's host: the shared certificate is not unused.
	if unused := page("alice", "/certificates?usage=unused"); strings.Contains(unused, "SharedGlobalCert") {
		t.Error("the global certificate used by another tenant is listed as unused")
	}

	viewer := page("viewer", "/certificates")
	for _, n := range append(others, "alice-own") {
		if strings.Contains(viewer, n) {
			t.Errorf("view-role Certificates page names %s", n)
		}
	}

	admin := page("admin", "/certificates")
	for _, n := range append(others[:3], "alice-own", "admin-global") {
		if !strings.Contains(admin, n) {
			t.Errorf("admin's Certificates page lacks %s", n)
		}
	}
}
