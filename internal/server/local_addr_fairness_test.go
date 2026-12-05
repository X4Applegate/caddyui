package server

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/auth"
	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1087: non-admin owners' names share the lookup budget fairly. Four
// owners with localAddrOwnerNames names each that never answer no longer
// use up every worker: a fifth owner's names are all looked up, and an
// administrator's too.
func TestLocalAddrTenantFairShare(t *testing.T) {
	e := newSecEnv(t)
	oldL, oldB := localAddrLookup, localAddrBudget
	t.Cleanup(func() { localAddrLookup, localAddrBudget = oldL, oldB })
	localAddrBudget = time.Second
	localAddrLookup = func(n caddy.LocalAddrName) error {
		if strings.HasPrefix(n.Host, "hang") {
			time.Sleep(3 * time.Second)
		} else {
			time.Sleep(50 * time.Millisecond)
		}
		return nil
	}
	var ps []models.ProxyHost
	id := int64(0)
	add := func(owner sql.NullInt64, name string) {
		id++
		ps = append(ps, models.ProxyHost{ID: id, OwnerID: owner, Domains: fmt.Sprintf("h%d.example.test", id), ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true, UpstreamLocalAddr: name})
	}
	for k := 0; k < 4; k++ {
		o := laTenant(t, e, fmt.Sprintf("hog%d", k))
		for i := 0; i < localAddrOwnerNames; i++ {
			add(o, fmt.Sprintf("hang%d-%d.src.test", k, i))
		}
	}
	fair := laTenant(t, e, "fair")
	for i := 0; i < localAddrOwnerNames; i++ {
		add(fair, fmt.Sprintf("fair%d.src.test", i))
	}
	add(sql.NullInt64{}, "admin.src.test")
	start := time.Now()
	out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(false), ps, nil, nil))
	if d := time.Since(start); d > localAddrBudget*8/5 {
		t.Fatalf("build took %v", d)
	}
	for i := 0; i < localAddrOwnerNames; i++ {
		if n := fmt.Sprintf(`"local_address":"fair%d.src.test"`, i); !strings.Contains(out, n) {
			t.Fatalf("the fifth owner's name %s timed out behind the others'", n)
		}
	}
	if !strings.Contains(out, `"local_address":"admin.src.test"`) {
		t.Fatal("administrator's name not deployed")
	}
	if strings.Contains(out, "hang") {
		t.Fatal("a name past the deadline deployed")
	}
}

// T-1087: owners are queued round-robin: with more owners than workers,
// each owner's first name is looked up before any owner's second.
func TestLocalAddrTenantRoundRobin(t *testing.T) {
	e := newSecEnv(t)
	oldL, oldB, oldW := localAddrLookup, localAddrBudget, localAddrWorkers
	t.Cleanup(func() { localAddrLookup, localAddrBudget, localAddrWorkers = oldL, oldB, oldW })
	localAddrBudget = 600 * time.Millisecond
	localAddrWorkers = 2
	localAddrLookup = func(n caddy.LocalAddrName) error {
		if strings.HasPrefix(n.Host, "hang") {
			time.Sleep(3 * time.Second)
		} else {
			time.Sleep(150 * time.Millisecond)
		}
		return nil
	}
	var ps []models.ProxyHost
	id := int64(0)
	add := func(owner sql.NullInt64, name string) {
		id++
		ps = append(ps, models.ProxyHost{ID: id, OwnerID: owner, Domains: fmt.Sprintf("h%d.example.test", id), ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true, UpstreamLocalAddr: name})
	}
	add(laTenant(t, e, "a"), "hang.src.test")
	b := laTenant(t, e, "b")
	for i := 0; i < localAddrOwnerNames; i++ {
		add(b, fmt.Sprintf("b%d.src.test", i))
	}
	add(laTenant(t, e, "c"), "c.src.test")
	out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(false), ps, nil, nil))
	if !strings.Contains(out, `"local_address":"c.src.test"`) {
		t.Fatalf("the last owner's only name timed out behind another owner's eight: %s", out)
	}
	if !strings.Contains(out, `"local_address":"b0.src.test"`) {
		t.Fatal("b's first name not deployed")
	}
}

// laTenant is a new non-admin account.
func laTenant(t *testing.T, e *secEnv, name string) sql.NullInt64 {
	t.Helper()
	hash, _ := auth.HashPassword("password-123")
	id, err := models.CreateUser(e.db, name+"-la@t", hash, name, models.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	return sql.NullInt64{Int64: id, Valid: true}
}

// T-1087 review: a name an administrator's row shares with a non-admin's
// is queued as the administrator's, whatever the row order: first, and
// not counted toward the owner's limit, so the owner still gets its own 8
// names looked up besides it.
func TestLocalAddrSharedNameIsTheAdministrators(t *testing.T) {
	e := newSecEnv(t)
	oldL, oldW := localAddrLookup, localAddrWorkers
	t.Cleanup(func() { localAddrLookup, localAddrWorkers = oldL, oldW })
	localAddrWorkers = 1
	var order []string
	localAddrLookup = func(n caddy.LocalAddrName) error {
		order = append(order, n.Host)
		return nil
	}
	alice := laTenant(t, e, "shared")
	var ps []models.ProxyHost
	host := func(id int64, owner sql.NullInt64, domain, name string) {
		ps = append(ps, models.ProxyHost{ID: id, OwnerID: owner, Domains: domain, ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true, UpstreamLocalAddr: name})
	}
	// The owner's rows first: its first name, then the shared one, then
	// seven more of its own (8 of its own in all).
	host(1, alice, "t0.example.test", "t0.src.test")
	host(2, alice, "t-shared.example.test", "shared.src.test")
	for i := 1; i < localAddrOwnerNames; i++ {
		host(int64(i+2), alice, fmt.Sprintf("t%d.example.test", i), fmt.Sprintf("t%d.src.test", i))
	}
	host(50, sql.NullInt64{}, "adm.example.test", "shared.src.test")
	built := e.s.buildMergedRoutesG(e.s.newTenantGuard(false), ps, nil, nil)
	if len(order) == 0 || order[0] != "shared.src.test" {
		t.Fatalf("lookup order %v: the administrator's name not first", order)
	}
	route := func(domain string) string {
		for _, r := range built {
			if j := deployedJSON(r); strings.Contains(j, `"`+domain+`"`) {
				return j
			}
		}
		t.Fatalf("no route for %s", domain)
		return ""
	}
	if !strings.Contains(route("adm.example.test"), `"local_address":"shared.src.test"`) {
		t.Fatalf("administrator's shared name not deployed: %s", route("adm.example.test"))
	}
	last := fmt.Sprintf("t%d", localAddrOwnerNames-1)
	if !strings.Contains(route(last+".example.test"), `"local_address":"`+last+`.src.test"`) {
		t.Fatalf("the shared name counted toward the owner's limit: its 8th own name left out: %s", route(last+".example.test"))
	}
}

// T-1087 round 2 (review repro): an owner's share does not leave workers
// idle. One owner with 8 names that take 600 ms each, beside one owner
// with one fast name, under a 1 s budget: every name resolves in time, as
// before T-1087 (a fixed share of 4 workers left 4 of them timing out).
// With 7 single-name owners beside it, the share is 1, and still every
// name is looked up in time.
func TestLocalAddrShareLeavesNoWorkerIdle(t *testing.T) {
	for _, others := range []int{1, 7} {
		t.Run(fmt.Sprintf("%d-others", others), func(t *testing.T) {
			e := newSecEnv(t)
			oldL, oldB := localAddrLookup, localAddrBudget
			t.Cleanup(func() { localAddrLookup, localAddrBudget = oldL, oldB })
			localAddrBudget = time.Second
			localAddrLookup = func(n caddy.LocalAddrName) error {
				if strings.HasPrefix(n.Host, "slow") {
					time.Sleep(600 * time.Millisecond)
				} else {
					time.Sleep(20 * time.Millisecond)
				}
				return nil
			}
			var ps []models.ProxyHost
			id := int64(0)
			add := func(owner sql.NullInt64, name string) {
				id++
				ps = append(ps, models.ProxyHost{ID: id, OwnerID: owner, Domains: fmt.Sprintf("h%d.example.test", id), ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true, UpstreamLocalAddr: name})
			}
			a := laTenant(t, e, "a")
			for i := 0; i < localAddrOwnerNames; i++ {
				add(a, fmt.Sprintf("slow%d.src.test", i))
			}
			for k := 0; k < others; k++ {
				add(laTenant(t, e, fmt.Sprintf("o%d", k)), fmt.Sprintf("fast%d.src.test", k))
			}
			out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(false), ps, nil, nil))
			for i := 0; i < localAddrOwnerNames; i++ {
				if n := fmt.Sprintf(`"local_address":"slow%d.src.test"`, i); !strings.Contains(out, n) {
					t.Fatalf("%s timed out: workers left idle", n)
				}
			}
			for k := 0; k < others; k++ {
				if n := fmt.Sprintf(`"local_address":"fast%d.src.test"`, k); !strings.Contains(out, n) {
					t.Fatalf("%s timed out", n)
				}
			}
		})
	}
}

// Round 2 (T-1114 item 2): an owner's limit is the owner's. Account A
// listing account B's name as its ninth no longer makes B lose it: the
// name is looked up for B, once, and B's host is deployed with it. A's own
// name past its limit is still not looked up nor deployed.
func TestLocalAddrOwnerCapIsPerAccount(t *testing.T) {
	e := newSecEnv(t)
	old := localAddrLookup
	t.Cleanup(func() { localAddrLookup = old })
	var mu sync.Mutex
	asked := map[string]int{}
	localAddrLookup = func(n caddy.LocalAddrName) error {
		mu.Lock()
		asked[n.Host]++
		mu.Unlock()
		return nil
	}
	a, b := laTenant(t, e, "capa"), laTenant(t, e, "capb")
	var ps []models.ProxyHost
	host := func(id int64, owner sql.NullInt64, domain, name string) {
		ps = append(ps, models.ProxyHost{ID: id, OwnerID: owner, Domains: domain, ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true, UpstreamLocalAddr: name})
	}
	for i := 0; i < localAddrOwnerNames; i++ {
		host(int64(i+1), a, fmt.Sprintf("a%d.example.test", i), fmt.Sprintf("a%d.src.test", i))
	}
	host(50, a, "a-shared.example.test", "shared.src.test") // A's ninth: past its limit
	host(51, a, "a-over.example.test", "a-over.src.test")   // A's tenth, A's alone
	host(60, b, "b.example.test", "shared.src.test")        // B's first
	g := e.s.newTenantGuard(false)
	built := e.s.buildMergedRoutesG(g, ps, nil, nil)
	route := func(domain string) string {
		for _, r := range built {
			if j := deployedJSON(r); strings.Contains(j, `"`+domain+`"`) {
				return j
			}
		}
		t.Fatalf("no route for %s", domain)
		return ""
	}
	if !strings.Contains(route("b.example.test"), `"local_address":"shared.src.test"`) {
		t.Fatalf("B lost its name to A's limit: %s", route("b.example.test"))
	}
	mu.Lock()
	sharedN, overN := asked["shared.src.test"], asked["a-over.src.test"]
	mu.Unlock()
	if sharedN != 1 || overN != 0 {
		t.Fatalf("lookups: shared %d (want 1), A's name past its limit %d (want 0)", sharedN, overN)
	}
	if strings.Contains(route("a-over.example.test"), "a-over.src.test") {
		t.Fatal("A's own name past its limit deployed")
	}
	// A name looked up anyway (here for B) costs A nothing more, so A's
	// host with it is deployed too: the outcome does not depend on the
	// order of the rows.
	if !strings.Contains(route("a-shared.example.test"), `"local_address":"shared.src.test"`) {
		t.Fatalf("A's host with a name looked up for B: %s", route("a-shared.example.test"))
	}
	la := g.localAddrs()
	if err := la.lookupErr(caddy.LocalAddrName{Host: "a-over.src.test", IPNet: "ip"}, a); !errors.Is(err, errLocalAddrOwnerCap) {
		t.Fatalf("A's name past its limit: %v", err)
	}
	if err := la.lookupErr(caddy.LocalAddrName{Host: "a-over.src.test", IPNet: "ip"}, b); errors.Is(err, errLocalAddrOwnerCap) {
		t.Fatal("A's limit applied to B")
	}
}
