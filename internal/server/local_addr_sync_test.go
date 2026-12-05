package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1018: a local-address host name that does not resolve at sync is left
// out (the rest of the config still loads), noted once, and restored once.
func TestUnresolvableLocalAddrLeftOutAtSync(t *testing.T) {
	e := newSecEnv(t)
	resolves := false
	calls := 0
	old := localAddrLookup
	localAddrLookup = func(h string) error {
		calls++
		if h != "src.example.test" {
			t.Fatalf("looked up %q", h)
		}
		if resolves {
			return nil
		}
		return errors.New("no such host")
	}
	t.Cleanup(func() { localAddrLookup = old })

	mk := func(d, la string) int64 {
		p := models.ProxyHost{Domains: d, ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080, Enabled: true, UpstreamLocalAddr: la}
		id, err := models.CreateProxyHost(e.db, 1, e.ids["admin"], &p)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a := mk("a.example.test", "tcp4/src.example.test:0")
	b := mk("b.example.test", "src.example.test")
	c := mk("c.example.test", "192.0.2.7")
	var buildG func(bool) string
	build := func() string { return buildG(true) }
	buildG = func(notes bool) string {
		var ps []models.ProxyHost
		for _, id := range []int64{a, b, c} {
			p, _ := models.GetProxyHost(e.db, id)
			ps = append(ps, *p)
		}
		return deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(notes), ps, nil, nil))
	}
	count := func(action string) int {
		var n int
		_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = ?`, action).Scan(&n)
		return n
	}

	out := build()
	if strings.Contains(out, "src.example.test") {
		t.Fatalf("unresolvable name deployed: %s", out)
	}
	if !strings.Contains(out, `"local_address":"192.0.2.7"`) {
		t.Fatalf("IP literal dropped: %s", out)
	}
	if calls != 1 {
		t.Fatalf("lookups per sync = %d, want 1", calls)
	}
	build()
	if n := count("local_address_skipped"); n != 2 {
		t.Fatalf("skipped notes = %d, want 2 (one per host, not per sync)", n)
	}
	resolves = true
	out = build()
	if !strings.Contains(out, `"local_address":"tcp4/src.example.test:0"`) {
		t.Fatalf("resolving name not deployed: %s", out)
	}
	build()
	if n := count("local_address_restored"); n != 2 {
		t.Fatalf("restored notes = %d, want 2", n)
	}
	// A preview (notes=false) never writes to the Activity Log.
	resolves = false
	if out := buildG(false); strings.Contains(out, "src.example.test") {
		t.Fatalf("preview deployed unresolvable name")
	}
	if n := count("local_address_skipped"); n != 2 {
		t.Fatalf("preview wrote notes")
	}
}
