// SPDX-License-Identifier: Apache-2.0

package server

import (
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1022: the scheduled probe pass stores the chain of ACME-managed
// certificates and auto-managed hosts, and the list and dashboard read it.
func TestManagedChainProbeFlagsACMEAndAutoHosts(t *testing.T) {
	bad := chainOf(t, "p384", "p256", "p384", "m.example.test", "app.example.test")
	addr := startChainTLSFixture(t, bad[:2])
	s := newProbeTestServer(t, addr)
	servers, _ := models.ListCaddyServers(s.DB)
	sid := servers[0].ID

	managed := models.Certificate{Name: "acme", Domains: "m.example.test", Source: models.CertSourceManaged}
	if _, err := models.CreateCertificate(s.DB, sid, 0, &managed); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"app.example.test", "other.example.test"} {
		h := models.ProxyHost{Domains: d, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 8080, Enabled: true, SSLEnabled: true}
		if _, err := models.CreateProxyHost(s.DB, sid, 0, &h); err != nil {
			t.Fatal(err)
		}
	}
	// Disabled and non-TLS hosts are not probed.
	off := models.ProxyHost{Domains: "off.example.test", ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 8080, Enabled: false, SSLEnabled: true}
	if _, err := models.CreateProxyHost(s.DB, sid, 0, &off); err != nil {
		t.Fatal(err)
	}

	if _, err := s.refreshCertificateProbes(0); err != nil {
		t.Fatal(err)
	}
	probes := s.managedChainProbesFor(sid)
	if len(probes) != 3 {
		t.Fatalf("probed names = %v, want m/app/other", probes)
	}
	if got := managedChainP256(probes, "M.Example.Test."); len(got) != 1 || got[0] != "Test Intermediate p256" {
		t.Fatalf("managed cert P256CAs = %v", got)
	}
	if got := managedChainP256(probes, "app.example.test"); len(got) != 1 {
		t.Fatalf("auto host P256CAs = %v", got)
	}
	// The fixture's leaf does not cover other.example.test: a mismatch
	// says nothing about that host's chain, so it is not flagged.
	if r := probes["other.example.test"]; len(r.P256CAs) != 0 || r.Error == "" {
		t.Fatalf("mismatched host = %+v", r)
	}

	certs, _ := models.ListCertificates(s.DB, sid)
	hosts, _ := models.ListProxyHosts(s.DB, sid, 0, true, nil)
	got := mergeHostNames(s.p256CAHosts(certs), managedP256CAHosts(probes, certs, hosts, nil, nil))
	if strings.Join(got, "|") != "app.example.test|m.example.test" {
		t.Fatalf("dashboard hosts = %v", got)
	}
	// A viewer who sees neither row is told about neither host.
	if got := managedP256CAHosts(probes, nil, nil, nil, nil); len(got) != 0 {
		t.Fatalf("hosts leaked to a viewer with no rows: %v", got)
	}
	recs := buildDashboardRecommendations(dashboardRecommendationInput{P256CAHosts: mergeHostNames(managedP256CAHosts(probes, certs, hosts, nil, nil)), Now: time.Now()})
	if rec, ok := findRecommendation(recs, "Certificates with a P-256 CA chain"); !ok || !strings.Contains(rec.Detail, "app.example.test") {
		t.Fatalf("dashboard recommendation = %+v (found %v)", rec, ok)
	}

	// Removing everything clears the stored document on the next pass.
	if _, err := s.DB.Exec(`DELETE FROM proxy_hosts`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`DELETE FROM certificates`); err != nil {
		t.Fatal(err)
	}
	// A second pass inside managedChainMinGap (the Refresh button) skips
	// the chain probe and keeps the stored result.
	if _, err := s.refreshCertificateProbes(0); err != nil {
		t.Fatal(err)
	}
	if p := s.managedChainProbesFor(sid); len(p) != 3 {
		t.Fatalf("pass inside the gap changed the stored probe: %v", p)
	}
	s.chainProbeAt[sid] = time.Now().Add(-managedChainMinGap - time.Second)
	if _, err := s.refreshCertificateProbes(0); err != nil {
		t.Fatal(err)
	}
	if p := s.managedChainProbesFor(sid); len(p) != 0 {
		t.Fatalf("stale names kept: %v", p)
	}
}

// A P-384 chain is never flagged for a managed certificate.
func TestManagedChainProbeIgnoresP384Chain(t *testing.T) {
	good := chainOf(t, "p256", "p384", "p384", "m.example.test")
	s := newProbeTestServer(t, startChainTLSFixture(t, good[:2]))
	servers, _ := models.ListCaddyServers(s.DB)
	if r := s.probeManagedChain(servers[0].ID, "m.example.test"); r.Error != "" || len(r.P256CAs) != 0 {
		t.Fatalf("P-384 chain result = %+v", r)
	}
}

func TestManagedChainProbeNamesWildcard(t *testing.T) {
	certs := []models.Certificate{{Source: models.CertSourceManaged, Domains: "*.wild.test"}, {Source: models.CertSourcePEM, Domains: "pem.test"}}
	if names := managedChainProbeNames(certs, nil, nil, nil); strings.Join(names, "|") != "caddyui-probe.wild.test" {
		t.Fatalf("names = %v", names)
	}
	// An auto-managed wildcard host is dialled as a synthetic child name.
	hosts := []models.ProxyHost{{Domains: "*.auto.test", Enabled: true, SSLEnabled: true}}
	if names := managedChainProbeNames(nil, hosts, nil, nil); strings.Join(names, "|") != "caddyui-probe.auto.test" {
		t.Fatalf("names = %v", names)
	}
	probes := map[string]managedChainResult{"caddyui-probe.wild.test": {P256CAs: []string{"CA"}}}
	if got := managedP256CAHosts(probes, certs, nil, nil, nil); strings.Join(got, "|") != "*.wild.test" {
		t.Fatalf("wildcard hosts = %v", got)
	}
}

// With no node address the chain probe does not fall back to dialling the
// user-entered name (review r1 finding 5).
func TestManagedChainProbeNeedsNodeAddress(t *testing.T) {
	s := newProbeTestServer(t, "")
	s.certProbeTargetFn = nil
	if _, err := s.DB.Exec(`UPDATE caddy_servers SET admin_url=''`); err != nil {
		t.Fatal(err)
	}
	servers, _ := models.ListCaddyServers(s.DB)
	if got := s.managedChainProbeTarget(servers[0].ID, "internal.example.test"); got != "" {
		t.Fatalf("target = %q, want none", got)
	}
	if r := s.probeManagedChain(servers[0].ID, "internal.example.test"); r.Error != "no node address to probe" {
		t.Fatalf("result = %+v", r)
	}
}
