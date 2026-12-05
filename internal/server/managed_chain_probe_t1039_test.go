// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1039 (review of T-1028) #1: a Refresh inside managedChainMinGap dials
// only the names with no stored result, keeps the stored results of the
// others, and drops names no longer configured.
func TestManagedChainProbeGapDialsOnlyMissingNames(t *testing.T) {
	var names []string
	for i := 1; i <= 22; i++ {
		names = append(names, fmt.Sprintf("h%02d.example.test", i))
	}
	chain := chainOf(t, "p384", "p256", "p384", names...)
	addr := startChainTLSFixture(t, chain[:2])
	s := newProbeTestServer(t, addr)
	var mu sync.Mutex
	var dialled []string
	s.certProbeTargetFn = func(_ int64, name string) string {
		mu.Lock()
		dialled = append(dialled, name)
		mu.Unlock()
		return addr
	}
	takeDials := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := dialled
		dialled = nil
		return out
	}
	servers, _ := models.ListCaddyServers(s.DB)
	sid := servers[0].ID
	ids := map[string]int64{}
	add := func(d string) {
		h := models.ProxyHost{Domains: d, ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 8080, Enabled: true, SSLEnabled: true}
		id, err := models.CreateProxyHost(s.DB, sid, 0, &h)
		if err != nil {
			t.Fatal(err)
		}
		ids[d] = id
	}
	for _, d := range names[:20] {
		add(d)
	}
	if _, err := s.refreshCertificateProbes(0); err != nil {
		t.Fatal(err)
	}
	if got := takeDials(); len(got) != 20 {
		t.Fatalf("full pass dialled %d names, want 20", len(got))
	}
	before := s.managedChainProbesFor(sid)
	fullAt := s.chainProbeAt[sid]

	add(names[20])
	if _, err := s.refreshCertificateProbes(sid); err != nil {
		t.Fatal(err)
	}
	if got := takeDials(); len(got) != 1 || got[0] != names[20] {
		t.Fatalf("Refresh inside the gap dialled %v, want only %s", got, names[20])
	}
	after := s.managedChainProbesFor(sid)
	if len(after) != 21 || len(managedChainP256(after, names[20])) != 1 {
		t.Fatalf("stored map after the partial pass: %d names, new name %+v", len(after), after[names[20]])
	}
	for _, d := range names[:20] {
		if !after[d].CheckedAt.Equal(before[d].CheckedAt) {
			t.Fatalf("%s was re-probed or lost: %+v -> %+v", d, before[d], after[d])
		}
	}
	if !s.chainProbeAt[sid].Equal(fullAt) {
		t.Fatal("a partial pass restarted the gap; the next full pass would be postponed")
	}

	// A removed name drops out when the partial pass rewrites the map.
	if err := models.DeleteProxyHost(s.DB, ids[names[0]]); err != nil {
		t.Fatal(err)
	}
	add(names[21])
	if _, err := s.refreshCertificateProbes(sid); err != nil {
		t.Fatal(err)
	}
	if got := takeDials(); len(got) != 1 || got[0] != names[21] {
		t.Fatalf("second Refresh dialled %v, want only %s", got, names[21])
	}
	after = s.managedChainProbesFor(sid)
	if _, ok := after[names[0]]; ok || len(after) != 21 {
		t.Fatalf("removed name kept or map size wrong: %d names, %s present=%v", len(after), names[0], ok)
	}

	// Nothing missing: no dial at all inside the gap.
	if _, err := s.refreshCertificateProbes(sid); err != nil {
		t.Fatal(err)
	}
	if got := takeDials(); len(got) != 0 {
		t.Fatalf("Refresh with nothing new dialled %v", got)
	}
}

// T-1039 #3: a certificate name that is never dialled (placeholder, port,
// path, space) is not a probe name and is never flagged.
func TestManagedCertificateProbeNamesSkipUndialledNames(t *testing.T) {
	c := models.Certificate{Source: models.CertSourceManaged, Domains: "ok.test, {env.SITE}, port.test:8443, a b.test, x.test/path"}
	if got := managedCertificateProbeNames(c); strings.Join(got, "|") != "ok.test" {
		t.Fatalf("probe names = %v, want only ok.test", got)
	}
	if got := managedChainProbeNames([]models.Certificate{c}, nil, nil, nil); strings.Join(got, "|") != "ok.test" {
		t.Fatalf("dialled names = %v", got)
	}
	probes := map[string]managedChainResult{"ok.test": {P256CAs: []string{"CA"}}}
	if got := managedP256CAHosts(probes, []models.Certificate{c}, nil, nil, nil); strings.Join(got, "|") != "ok.test" {
		t.Fatalf("flagged %v, want only ok.test (the other names are never dialled)", got)
	}
}
