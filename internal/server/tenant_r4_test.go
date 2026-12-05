// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1004 review round 4.

func deployedJSON(routes ...any) string {
	b, _ := json.Marshal(routes)
	return string(b)
}

// --- item 1: admin ports compared as numbers ----------------------------------

func TestTenantAdminPortIsComparedAsANumber(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{"pubadmin.example.test": {"203.0.113.2"}, "alias.example.test": {"203.0.113.2"}}})
	e := newSecEnv(t)
	addNode(t, e, "http://pubadmin.example.test:2019")
	addNode(t, e, "http://198.51.100.20:02019") // literal, port with a leading zero
	for _, d := range []string{"203.0.113.2:02019", "203.0.113.2:0002019", "alias.example.test:02019", "198.51.100.20:2019", "198.51.100.20:02019"} {
		if why := refused(t, e, rpRoute(d, "")); why == "" {
			t.Errorf("%s: allowed", d)
		}
	}
	if why := refused(t, e, rpRoute("203.0.113.9:80", `,"headers":{"request":{"set":{"Host":["203.0.113.2:02019"]}}}`)); why == "" {
		t.Errorf("Host 203.0.113.2:02019: allowed")
	}
	if why := refused(t, e, rpRoute("203.0.113.9:80", `,"transport":{"protocol":"http","network_proxy":{"from":"url","url":"http://203.0.113.2:02019"}}`)); why == "" {
		t.Errorf("forward proxy on :02019: allowed")
	}
	for _, d := range []string{"203.0.113.2:2020", "203.0.113.2:443", "198.51.100.20:443"} {
		if why := refused(t, e, rpRoute(d, "")); why != "" {
			t.Errorf("%s: refused: %s", d, why)
		}
	}
}

// --- item 2: an admin name that does not resolve never takes sites offline -----

func tenantRaw(e *secEnv, id int64, host, dial string) models.RawRoute {
	return models.RawRoute{ID: id, Label: host, Enabled: true, OwnerID: ownerNull(e.ids["alice"]),
		JSONData: strings.Replace(rpRoute(dial, ""), "t.example.test", host, 1)}
}

func TestAdminNameThatDoesNotResolveKeepsTenantSitesDeployed(t *testing.T) {
	installDNS(t, &dnsFake{
		table: map[string][]string{},
		fail:  map[string]bool{"flaky-node.example.test": true}, // SERVFAIL / timeout, never resolved
	})
	e := newSecEnv(t)
	addNode(t, e, "http://decommissioned.example.test:2019") // NXDOMAIN
	addNode(t, e, "http://flaky-node.example.test:2019")
	raws := []models.RawRoute{tenantRaw(e, 1, "a.example.test", "10.0.0.5:80"), tenantRaw(e, 2, "b.example.test", "192.168.1.9:8080")}
	out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(true), nil, nil, raws))
	for _, h := range []string{"a.example.test", "b.example.test"} {
		if !strings.Contains(out, h) {
			t.Errorf("sync dropped %s because an admin name does not resolve: %s", h, out)
		}
	}
	var n int
	_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE actor = 'system' AND action = 'tenant_guard_admin_unresolved'`).Scan(&n)
	if n != 1 {
		t.Errorf("Activity Log entries: %d, want 1", n)
	}
	// A save: only the name that never resolved (a failed lookup) holds new
	// private upstreams back; the NXDOMAIN one never does.
	if msg := e.s.validateRawRouteForUser(&models.User{ID: e.ids["alice"], Role: models.RoleUser}, &models.RawRoute{Label: "n", Enabled: true, JSONData: rpRoute("10.0.0.7:80", "")}); !strings.Contains(msg, "until CaddyUI has resolved") {
		t.Errorf("save of a new private upstream while an admin name never resolved: %q", msg)
	}
}

func TestAdminNameThatDoesNotExistNeverHoldsSavesBack(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{}})
	e := newSecEnv(t)
	addNode(t, e, "http://decommissioned.example.test:2019") // NXDOMAIN
	if msg := e.s.validateRawRouteForUser(&models.User{ID: e.ids["alice"], Role: models.RoleUser}, &models.RawRoute{Label: "n", Enabled: true, JSONData: rpRoute("10.0.0.7:80", "")}); msg != "" {
		t.Errorf("save refused because of an admin name that does not exist: %s", msg)
	}
	if rec := e.do(t, "alice", http.MethodPost, "/raw-routes", url.Values{"label": {"x"}, "json_data": {strings.Replace(rpRoute("10.0.0.7:80", ""), "t.example.test", "alice.example.test", 1)}, "enabled": {"on"}}); rec.Code != http.StatusSeeOther {
		t.Errorf("UI save: %d %s", rec.Code, excerpt(rec.Body.String(), "Not allowed"))
	}
}

func TestAdminAddressesSurviveARestartDuringADNSFailure(t *testing.T) {
	f := installDNS(t, &dnsFake{table: map[string][]string{"caddy": {"172.18.0.2"}}, fail: map[string]bool{}})
	e := newSecEnv(t)
	addNode(t, e, "http://caddy:2019")
	if why := refused(t, e, rpRoute("172.18.0.2:80", "")); why == "" {
		t.Fatalf("baseline: the admin address is allowed")
	}
	// Restart (a new Server on the same database) while DNS fails.
	f.mu.Lock()
	delete(f.table, "caddy")
	f.fail["caddy"] = true
	f.mu.Unlock()
	s2 := &Server{DB: e.db, Caddy: e.s.Caddy, Templates: e.s.Templates, healthFailures: map[int64]int{}, appHealth: map[int64]appHealthEntry{}}
	raws := []models.RawRoute{tenantRaw(e, 1, "a.example.test", "10.0.0.5:80"), tenantRaw(e, 2, "evil.example.test", "172.18.0.2:2019")}
	out := deployedJSON(s2.buildMergedRoutesG(s2.newTenantGuard(true), nil, nil, raws))
	if !strings.Contains(out, "a.example.test") {
		t.Errorf("after a restart during a DNS failure, a private-upstream site was dropped: %s", out)
	}
	if strings.Contains(out, "evil.example.test") {
		t.Errorf("after a restart during a DNS failure, the admin's last known address was allowed: %s", out)
	}
	if msg := s2.validateRawRouteForUser(&models.User{ID: e.ids["alice"], Role: models.RoleUser}, &models.RawRoute{Label: "n", Enabled: true, JSONData: rpRoute("10.0.0.7:80", "")}); msg != "" {
		t.Errorf("after a restart, a save is held back although the admin's addresses are stored: %s", msg)
	}
}

// A name that did not exist before a restart does not hold saves back when
// DNS fails after it.
func TestAdminNameThatDidNotExistStillDoesNotAfterARestart(t *testing.T) {
	f := installDNS(t, &dnsFake{table: map[string][]string{}, fail: map[string]bool{}})
	e := newSecEnv(t)
	addNode(t, e, "http://decommissioned.example.test:2019") // NXDOMAIN
	_ = e.s.adminHostSet()
	f.mu.Lock()
	f.fail["decommissioned.example.test"] = true
	f.mu.Unlock()
	s2 := &Server{DB: e.db, Caddy: e.s.Caddy, Templates: e.s.Templates, healthFailures: map[int64]int{}, appHealth: map[int64]appHealthEntry{}}
	if msg := s2.validateRawRouteForUser(&models.User{ID: e.ids["alice"], Role: models.RoleUser}, &models.RawRoute{Label: "n", Enabled: true, JSONData: rpRoute("10.0.0.7:80", "")}); msg != "" {
		t.Errorf("after a restart during a DNS failure, a name known not to exist holds saves back: %s", msg)
	}
}

// --- item 3: a guard keeps its results; a late name gets its own wait ----------

func TestLongSyncKeepsEveryTenantHostOnEveryListener(t *testing.T) {
	if testing.Short() {
		t.Skip("sleeps 11 s")
	}
	// DNS answers in 20 ms.
	f := installDNS(t, &dnsFake{table: map[string][]string{"app.example.test": {"203.0.113.60"}, "late.example.test": {"203.0.113.61"}},
		delay: map[string]time.Duration{"app.example.test": 20 * time.Millisecond, "late.example.test": 20 * time.Millisecond}})
	e := newSecEnv(t)
	g := e.s.newTenantGuard(true)
	alice := ownerNull(e.ids["alice"])
	p := models.ProxyHost{ID: 1, Domains: "shop.example.test", ForwardScheme: "http", ForwardHost: "app.example.test", ForwardPort: 80, Enabled: true, OwnerID: alice}
	https := deployedJSON(e.s.buildMergedRoutesG(g, []models.ProxyHost{p}, nil, nil))
	time.Sleep(11 * time.Second) // as a slow HTTPS build would take
	http80 := deployedJSON(e.s.buildHTTPRoutesG(g, []models.ProxyHost{p}, nil, nil))
	if !strings.Contains(https, "shop.example.test") || !strings.Contains(http80, "shop.example.test") {
		t.Errorf("a tenant host is missing after a long build: https=%v :80=%v", strings.Contains(https, "shop.example.test"), strings.Contains(http80, "shop.example.test"))
	}
	if n := f.count("app.example.test"); n != 1 {
		t.Errorf("app.example.test looked up %d times in one sync, want 1", n)
	}
	// A name first reached late in the sync is looked up then, and waited for.
	late := models.ProxyHost{ID: 2, Domains: "late-shop.example.test", ForwardScheme: "http", ForwardHost: "late.example.test", ForwardPort: 80, Enabled: true, OwnerID: alice}
	if out := deployedJSON(e.s.buildHTTPRoutesG(g, []models.ProxyHost{late}, nil, nil)); !strings.Contains(out, "late-shop.example.test") {
		t.Errorf("a name first reached after 11 s was not resolved: %s", out)
	}
}

// --- item 4: one owner's hanging names never hold another owner's -------------

func TestOneOwnersHangingNamesDoNotStarveAnother(t *testing.T) {
	f := &dnsFake{table: map[string][]string{"bob-app.example.test": {"203.0.113.70"}}, hang: map[string]bool{}}
	var raws []models.RawRoute
	installDNS(t, f)
	e := newSecEnv(t)
	alice, bob := ownerNull(e.ids["alice"]), ownerNull(e.ids["bob"])
	for r := 0; r < 4; r++ {
		var ups []string
		for i := 0; i < 32; i++ {
			n := fmt.Sprintf("hang-%d-%d.example.test", r, i)
			f.hang[n] = true
			ups = append(ups, `{"dial":"`+n+`:80"}`)
		}
		raws = append(raws, models.RawRoute{ID: int64(r + 1), Label: "a", Enabled: true, OwnerID: alice,
			JSONData: fmt.Sprintf(`{"match":[{"host":["a%d.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[%s]}]}`, r, strings.Join(ups, ","))})
	}
	raws = append(raws, models.RawRoute{ID: 99, Label: "b", Enabled: true, OwnerID: bob, JSONData: strings.Replace(rpRoute("bob-app.example.test:80", ""), "t.example.test", "bob.example.test", 1)})
	start := time.Now()
	out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(true), nil, nil, raws))
	took := time.Since(start)
	t.Logf("build with 128 hanging names of one owner: %v", took)
	if !strings.Contains(out, "bob.example.test") {
		t.Errorf("another owner's row was starved: %s", out)
	}
	// Round 6: the last of alice's rows waits behind her own backlog and
	// has no earlier answers: deployed unverified (a follow-up sync judges
	// it once the lookups have answered).
	if !strings.Contains(out, "a3.example.test") {
		t.Errorf("a row whose lookups were queued behind its owner's own backlog was dropped")
	}
	if took > 9*time.Second {
		t.Errorf("build took %v", took)
	}

	// The other way round, with names nobody looked up yet: alice's
	// lookups are already queued (her rows were built first and left
	// lookups waiting), then bob's row is built.
	var aliceRows []models.RawRoute
	for r := 0; r < 4; r++ {
		var ups []string
		for i := 0; i < 32; i++ {
			n := fmt.Sprintf("hang2-%d-%d.example.test", r, i)
			f.mu.Lock()
			f.hang[n] = true
			f.mu.Unlock()
			ups = append(ups, `{"dial":"`+n+`:80"}`)
		}
		aliceRows = append(aliceRows, models.RawRoute{ID: int64(r + 10), Label: "a", Enabled: true, OwnerID: alice,
			JSONData: fmt.Sprintf(`{"match":[{"host":["c%d.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[%s]}]}`, r, strings.Join(ups, ","))})
	}
	f.set("bob-app2.example.test", "203.0.113.71")
	bobOnly := []models.RawRoute{{ID: 98, Label: "b", Enabled: true, OwnerID: bob, JSONData: strings.Replace(rpRoute("bob-app2.example.test:80", ""), "t.example.test", "bob.example.test", 1)}}
	_ = e.s.buildMergedRoutesG(e.s.newTenantGuard(false), nil, nil, aliceRows)
	start = time.Now()
	out = deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(false), nil, nil, bobOnly))
	if !strings.Contains(out, "bob.example.test") || time.Since(start) > 1500*time.Millisecond {
		t.Errorf("with another owner's lookups queued, bob's row: deployed=%v after %v", strings.Contains(out, "bob.example.test"), time.Since(start))
	}
}

// --- item 5: a public admin address written as a literal ------------------------

func TestPublicLiteralAdminAddressAllowsTenantSitesOnIt(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{"shop.example.test": {"198.51.100.20"}, "api.example.test": {"198.51.100.30"}}})
	e := newSecEnv(t)
	addNode(t, e, "http://198.51.100.20:2019")
	// Admin on 443 of a public address, behind credentials: no address
	// block (round 5: only with credentials).
	if _, err := models.CreateCaddyServer(e.db, &models.CaddyServer{Name: "authed", AdminURL: "https://198.51.100.30", AdminUsername: "u", AdminPassword: "p", Type: models.CaddyServerTypeManaged}); err != nil {
		t.Fatal(err)
	}
	alice := &models.User{ID: e.ids["alice"], Role: models.RoleUser}
	for _, d := range []string{"shop.example.test", "api.example.test"} {
		p := models.ProxyHost{Domains: d, ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true}
		if msg := e.s.validateProxyUpstreamsForUser(alice, &p); msg != "" {
			t.Errorf("domain %s on a public admin node's address: %s", d, msg)
		}
	}
	if why := refused(t, e, rpRoute("198.51.100.20:2019", "")); why == "" {
		t.Errorf("the admin port of a literal public admin address: allowed")
	}
	if why := refused(t, e, rpRoute("198.51.100.30:443", "")); why != "" {
		t.Errorf("a public admin address on 443 is denied by address: %s", why)
	}
}

// --- item 7: only Caddy's own Host refusal counts as "Host check on" -------------

func TestAdminBindProbeIgnoresOtherRefusals(t *testing.T) {
	srv := fakeAdminFunc(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"client is not allowed to access from origin ''"}`))
	})
	_, _, known := caddyNew(srv).AdminBindProbe(t.Context())
	if known {
		t.Errorf("a 403 about the Origin header was read as the Host check")
	}
}

func fakeAdminFunc(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func caddyNew(srv *httptest.Server) *caddy.Client { return caddy.New(srv.URL, "", "") }

// --- item 8: a lookup uses the resolver it started with ---------------------------

func TestNameLookupCapturesTheResolver(t *testing.T) {
	f := installDNS(t, &dnsFake{table: map[string][]string{"slow.example.test": {"203.0.113.80"}}, delay: map[string]time.Duration{"slow.example.test": 200 * time.Millisecond}})
	e := newSecEnv(t)
	entry := e.s.startNameLookup(nameKey{e.ids["alice"], "slow.example.test"})
	// Another test (or this one's cleanup) swaps the resolver while the
	// lookup is in flight: the lookup keeps the one it started with (and,
	// under -race, does not read the variable concurrently).
	lookupIPAddrs = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	<-entry.done
	if len(entry.ips) != 1 || entry.ips[0].String() != "203.0.113.80" || f.count("slow.example.test") != 1 {
		t.Errorf("the lookup used another resolver: %v", entry.ips)
	}
}

// Every proxy host's route is built (Advanced config output included) before
// any is judged, so all of their names are looked up at once.
func TestProxyHostNamesAreLookedUpTogether(t *testing.T) {
	f := &dnsFake{table: map[string][]string{}, delay: map[string]time.Duration{}}
	var ps []models.ProxyHost
	installDNS(t, f)
	e := newSecEnv(t)
	for i := 0; i < 4; i++ {
		n := fmt.Sprintf("slow%d.example.test", i)
		f.table[n] = []string{"203.0.113.90"}
		f.delay[n] = time.Second
		ps = append(ps, models.ProxyHost{ID: int64(i + 1), Domains: fmt.Sprintf("p%d.example.test", i), ForwardScheme: "http", ForwardHost: n, ForwardPort: 80, Enabled: true, OwnerID: ownerNull(e.ids["alice"])})
	}
	start := time.Now()
	out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(false), ps, nil, nil))
	took := time.Since(start)
	if strings.Count(out, "slow") != 4 {
		t.Errorf("not every host was deployed: %s", out)
	}
	if took > 2500*time.Millisecond {
		t.Errorf("4 hosts whose names take 1 s each: build took %v, want them looked up together", took)
	}
}

// A name that appears only in a proxy host's Advanced config output is
// looked up with the others, not when its host is reached.
func TestAdvancedConfigNamesAreLookedUpWithTheOthers(t *testing.T) {
	f := installDNS(t, &dnsFake{
		table: map[string][]string{"slow-fwd.example.test": {"203.0.113.91"}, "slowadv.example.test": {"203.0.113.92"}},
		delay: map[string]time.Duration{"slow-fwd.example.test": time.Second, "slowadv.example.test": time.Second},
	})
	e := newSecEnv(t)
	e.adaptResponse = `{"result":{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"handle":[{"handler":"headers","request":{"set":{"Host":["slowadv.example.test"]}}}]}]}}}}}}`
	alice := ownerNull(e.ids["alice"])
	ps := []models.ProxyHost{
		{ID: 1, Domains: "fwd.example.test", ForwardScheme: "http", ForwardHost: "slow-fwd.example.test", ForwardPort: 80, Enabled: true, OwnerID: alice},
		{ID: 2, Domains: "adv.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.93", ForwardPort: 80, Enabled: true, OwnerID: alice, AdvancedConfig: "request_header X-Adv 1"},
	}
	start := time.Now()
	out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(false), ps, nil, nil))
	took := time.Since(start)
	t.Logf("build took %v", took)
	if !strings.Contains(out, "slowadv.example.test") || !strings.Contains(out, "fwd.example.test") {
		t.Fatalf("hosts not deployed: %s", out)
	}
	if took > 1700*time.Millisecond {
		t.Errorf("the Advanced config's name was looked up only when its host was reached: %v", took)
	}
	_ = f
}

// Round 5: without credentials, an admin API on a public address's web port
// is blocked on that port like any other admin port.
func TestPublicAdminOnAWebPortWithoutCredentialsIsBlocked(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{"api.example.test": {"198.51.100.30"}}})
	e := newSecEnv(t)
	addNode(t, e, "https://198.51.100.30")
	if why := refused(t, e, rpRoute("198.51.100.30:443", "")); why == "" {
		t.Errorf("443 of a public admin address without credentials: allowed")
	}
	if why := refused(t, e, rpRoute("198.51.100.30:8080", "")); why != "" {
		t.Errorf("another port of it: refused: %s", why)
	}
}
