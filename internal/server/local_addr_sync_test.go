package server

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1018: a local-address host name that does not resolve at sync is left
// out (the rest of the config still loads), noted once, and restored once.
func TestUnresolvableLocalAddrLeftOutAtSync(t *testing.T) {
	e := newSecEnv(t)
	resolves := false
	calls := 0
	old := localAddrLookup
	var mu sync.Mutex
	localAddrLookup = func(n caddy.LocalAddrName) error {
		mu.Lock()
		calls++
		mu.Unlock()
		if n.Host != "src.example.test" {
			t.Errorf("looked up %q", n)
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
	// One lookup per name and family: tcp4/src.example.test needs an IPv4
	// address, src.example.test any (T-1046 review round 2).
	if calls != 2 {
		t.Fatalf("lookups per sync = %d, want 2", calls)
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

// T-1031 review: lookups of one sync run in parallel under one deadline, so
// names that never answer cannot stall the sync.
func TestLocalAddrLookupsParallelUnderDeadline(t *testing.T) {
	e := newSecEnv(t)
	oldL, oldB := localAddrLookup, localAddrBudget
	t.Cleanup(func() { localAddrLookup, localAddrBudget = oldL, oldB })
	localAddrBudget = 600 * time.Millisecond
	localAddrLookup = func(n caddy.LocalAddrName) error {
		h := n.String()
		if strings.HasPrefix(h, "hang") {
			time.Sleep(3 * time.Second)
			return nil
		}
		time.Sleep(200 * time.Millisecond)
		return nil
	}
	var ps []models.ProxyHost
	for i := 0; i < 10; i++ {
		ps = append(ps, models.ProxyHost{ID: int64(i + 1), Domains: fmt.Sprintf("h%d.example.test", i), ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true, UpstreamLocalAddr: fmt.Sprintf("src%d.example.test", i)})
	}
	ps = append(ps, models.ProxyHost{ID: 99, Domains: "x.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true, UpstreamLocalAddr: "hang.example.test"})
	start := time.Now()
	out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(false), ps, nil, nil))
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("sync took %v, lookups not parallel / not bounded", d)
	}
	if !strings.Contains(out, "src9.example.test") {
		t.Fatalf("resolving name left out: %s", out)
	}
	if strings.Contains(out, "hang.example.test") {
		t.Fatalf("name past the deadline deployed")
	}
}

// T-1031 review: a non-admin owner gets a bounded number of lookups per
// sync; an administrator's names are always looked up.
func TestLocalAddrTenantNameCap(t *testing.T) {
	e := newSecEnv(t)
	old := localAddrLookup
	t.Cleanup(func() { localAddrLookup = old })
	var mu sync.Mutex
	asked := map[string]bool{}
	localAddrLookup = func(n caddy.LocalAddrName) error {
		h := n.String()
		mu.Lock()
		asked[h] = true
		mu.Unlock()
		return nil
	}
	alice := sql.NullInt64{Int64: e.ids["alice"], Valid: true}
	var ps []models.ProxyHost
	for i := 0; i < localAddrOwnerNames+3; i++ {
		ps = append(ps, models.ProxyHost{ID: int64(i + 1), OwnerID: alice, Domains: fmt.Sprintf("t%d.example.test", i), ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true, UpstreamLocalAddr: fmt.Sprintf("t%d.src.test", i)})
	}
	ps = append(ps, models.ProxyHost{ID: 99, Domains: "a.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true, UpstreamLocalAddr: "admin.src.test"})
	g := e.s.newTenantGuard(false)
	out := deployedJSON(e.s.buildMergedRoutesG(g, ps, nil, nil))
	if !asked["admin.src.test"] {
		t.Fatal("admin name not looked up")
	}
	if n := len(asked) - 1; n != localAddrOwnerNames {
		t.Fatalf("tenant lookups = %d, want %d", n, localAddrOwnerNames)
	}
	last := fmt.Sprintf("t%d.src.test", localAddrOwnerNames+2)
	if err := g.localAddrs().lookupErr(caddy.LocalAddrName{Host: last, IPNet: "ip"}, alice); !errors.Is(err, errLocalAddrOwnerCap) {
		t.Fatalf("name over the owner's cap: %v, want the cap error", err)
	}
	if !strings.Contains(out, `"local_address":"t0.src.test"`) {
		t.Fatalf("tenant name under the cap not deployed: %s", out)
	}
	if strings.Contains(out, last) {
		t.Fatal("name over the owner's cap deployed")
	}
}

// T-1031 review: both builds of one sync share lookups and notes; an edit
// to an IP or disabling a dropped host clears its state without a false
// "restored" entry.
func TestLocalAddrNotesOncePerSyncAndNoFalseRestore(t *testing.T) {
	e := newSecEnv(t)
	old := localAddrLookup
	t.Cleanup(func() { localAddrLookup = old })
	calls := 0
	localAddrLookup = func(caddy.LocalAddrName) error { calls++; return errors.New("no such host") }
	p := models.ProxyHost{Domains: "a.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080, Enabled: true, UpstreamLocalAddr: "src.example.test"}
	id, err := models.CreateProxyHost(e.db, 1, e.ids["admin"], &p)
	if err != nil {
		t.Fatal(err)
	}
	p.ID = id
	count := func(action string) int {
		var n int
		_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = ?`, action).Scan(&n)
		return n
	}
	g := e.s.newTenantGuard(true)
	e.s.buildMergedRoutesG(g, []models.ProxyHost{p}, nil, nil)
	e.s.buildMergedRoutesG(g, []models.ProxyHost{p}, nil, nil) // the :80 build
	if calls != 1 || count("local_address_skipped") != 1 {
		t.Fatalf("calls=%d skipped=%d, want 1/1", calls, count("local_address_skipped"))
	}
	ip := p
	ip.UpstreamLocalAddr = "192.0.2.9"
	e.s.buildMergedRoutesG(e.s.newTenantGuard(true), []models.ProxyHost{ip}, nil, nil)
	if n := count("local_address_restored"); n != 0 {
		t.Fatalf("edit to IP wrote %d restored notes", n)
	}
	e.s.buildMergedRoutesG(e.s.newTenantGuard(true), []models.ProxyHost{p}, nil, nil) // dropped again
	off := p
	off.Enabled = false
	e.s.buildMergedRoutesG(e.s.newTenantGuard(true), []models.ProxyHost{off}, nil, nil)
	e.s.localAddrMu.Lock()
	left := len(e.s.localAddrDropped)
	e.s.localAddrMu.Unlock()
	if left != 0 || count("local_address_restored") != 0 {
		t.Fatalf("disabled host kept state (%d) or wrote restored", left)
	}
}
