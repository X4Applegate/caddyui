// SPDX-License-Identifier: Apache-2.0

package server

import (
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1028 #1: a Refresh inside managedChainMinGap still probes a name that
// has no stored result yet.
func TestManagedChainProbeGapBypassedForNewName(t *testing.T) {
	bad := chainOf(t, "p384", "p256", "p384", "a.example.test", "b.example.test")
	s := newProbeTestServer(t, startChainTLSFixture(t, bad[:2]))
	servers, _ := models.ListCaddyServers(s.DB)
	sid := servers[0].ID
	add := func(d string) {
		h := models.ProxyHost{Domains: d, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 8080, Enabled: true, SSLEnabled: true}
		if _, err := models.CreateProxyHost(s.DB, sid, 0, &h); err != nil {
			t.Fatal(err)
		}
	}
	add("a.example.test")
	if _, err := s.refreshCertificateProbes(0); err != nil {
		t.Fatal(err)
	}
	add("b.example.test")
	if _, err := s.refreshCertificateProbes(sid); err != nil {
		t.Fatal(err)
	}
	if got := managedChainP256(s.managedChainProbesFor(sid), "b.example.test"); len(got) != 1 {
		t.Fatalf("new host not probed inside the gap: %v", s.managedChainProbesFor(sid))
	}
}

// T-1028 #2: every name on a multi-name ACME certificate is dialled and
// judged on its own result.
func TestManagedChainProbeEveryCertificateName(t *testing.T) {
	c := models.Certificate{Source: models.CertSourceManaged, Domains: "one.test, *.two.test"}
	names := managedChainProbeNames([]models.Certificate{c}, nil, nil, nil)
	if strings.Join(names, "|") != "caddyui-probe.two.test|one.test" {
		t.Fatalf("names = %v", names)
	}
	at := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	probes := map[string]managedChainResult{
		"one.test":               {P256CAs: []string{"CA"}, CheckedAt: at},
		"caddyui-probe.two.test": {CheckedAt: at.Add(time.Minute)},
	}
	cas, when := managedCertificateChainP256(probes, c)
	if len(cas) != 1 || !when.Equal(at.Add(time.Minute)) {
		t.Fatalf("cas=%v at=%v", cas, when)
	}
	if got := managedP256CAHosts(probes, []models.Certificate{c}, nil, nil, nil); strings.Join(got, "|") != "one.test" {
		t.Fatalf("hosts = %v (a name served a clean chain must not be flagged)", got)
	}
	// A name whose dial failed inherits the certificate's other result.
	probes["caddyui-probe.two.test"] = managedChainResult{Error: "timeout"}
	if got := managedP256CAHosts(probes, []models.Certificate{c}, nil, nil, nil); len(got) != 2 {
		t.Fatalf("hosts = %v", got)
	}
}

// T-1028 #4/#5: stored probes for deleted or unmanaged servers are removed,
// and one server's ListCertificates failure does not abort the pass.
func TestManagedChainProbeCleanupAndPerServerErrors(t *testing.T) {
	s := newProbeTestServer(t, "")
	servers, _ := models.ListCaddyServers(s.DB)
	sid := servers[0].ID
	for _, k := range []string{managedChainProbeKey(sid), managedChainProbeKey(9999)} {
		if err := models.SetSetting(s.DB, k, `{"x.test":{"checked_at":"2026-12-05T00:00:00Z"}}`); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.cleanupManagedChainProbes(servers); err != nil {
		t.Fatal(err)
	}
	if v, _ := models.GetSetting(s.DB, managedChainProbeKey(9999)); v != "" {
		t.Fatalf("orphan kept: %q", v)
	}
	if v, _ := models.GetSetting(s.DB, managedChainProbeKey(sid)); v == "" {
		t.Fatal("live server's probe removed")
	}
	servers[0].Type = "unmanaged-test"
	if err := s.cleanupManagedChainProbes(servers); err != nil {
		t.Fatal(err)
	}
	if v, _ := models.GetSetting(s.DB, managedChainProbeKey(sid)); v != "" {
		t.Fatal("probe kept for a server that is no longer managed")
	}

	// Break the certificates table: the pass reports the error per server
	// instead of returning before any probe ran.
	if _, err := s.DB.Exec(`ALTER TABLE certificates RENAME TO certificates_gone`); err != nil {
		t.Fatal(err)
	}
	_, err := s.refreshCertificateProbes(0)
	if err == nil || !strings.Contains(err.Error(), "Primary: list certificates") ||
		!strings.Contains(err.Error(), "Primary: chain probe") {
		t.Fatalf("err = %v", err)
	}
}
