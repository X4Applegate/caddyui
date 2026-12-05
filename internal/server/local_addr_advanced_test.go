package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1046: a transport.local_address that a proxy host's Advanced config
// merges into its reverse_proxy is checked at sync like the field: left out
// when its host name does not resolve, deployed when it does.
func TestAdvancedConfigLocalAddrCheckedAtSync(t *testing.T) {
	s, conn, sid, _, admin, _ := newRound12Fixture(t, "", func(string) (int, string) {
		return 200, `{"result":{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"match":[{"host":["adv.example.test"]}],"handle":[{"handler":"reverse_proxy","transport":{"protocol":"http","local_address":"adv-src.example.test"}}],"terminal":true}]}}}}}}`
	})
	resolves := false
	calls := 0
	old := localAddrLookup
	localAddrLookup = func(h string) error {
		calls++
		if h != "adv-src.example.test" {
			t.Fatalf("looked up %q", h)
		}
		if resolves {
			return nil
		}
		return errors.New("no such host")
	}
	t.Cleanup(func() { localAddrLookup = old })

	p := models.ProxyHost{Domains: "adv.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080, Enabled: true,
		AdvancedConfig: "reverse_proxy {\n\ttransport http {\n\t\tlocal_address adv-src.example.test\n\t}\n}\n"}
	id, err := models.CreateProxyHost(conn, sid, admin.ID, &p)
	if err != nil {
		t.Fatal(err)
	}
	build := func() string {
		got, _ := models.GetProxyHost(conn, id)
		return deployedJSON(s.buildMergedRoutesG(s.newTenantGuard(true), []models.ProxyHost{*got}, nil, nil))
	}
	count := func(action string) int {
		var n int
		_ = conn.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = ?`, action).Scan(&n)
		return n
	}

	out := build()
	if strings.Contains(out, "adv-src.example.test") {
		t.Fatalf("unresolvable Advanced local_address deployed: %s", out)
	}
	if !strings.Contains(out, `"protocol":"http"`) {
		t.Fatalf("rest of the Advanced transport lost: %s", out)
	}
	if calls != 1 {
		t.Fatalf("lookups = %d, want 1", calls)
	}
	build()
	if n := count("local_address_skipped"); n != 1 {
		t.Fatalf("skipped notes = %d, want 1", n)
	}
	resolves = true
	out = build()
	if !strings.Contains(out, `"local_address":"adv-src.example.test"`) {
		t.Fatalf("resolving Advanced local_address not deployed: %s", out)
	}
	if n := count("local_address_restored"); n != 1 {
		t.Fatalf("restored notes = %d, want 1", n)
	}
}
