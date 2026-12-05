package server

import (
	"database/sql"
	"fmt"
	"strings"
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
