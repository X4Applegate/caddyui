// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1004 review round 5.

func aliceUser(e *secEnv) *models.User {
	return &models.User{ID: e.ids["alice"], Role: models.RoleUser}
}

func expireAdminIPs(s *Server) {
	s.adminIPMu.Lock()
	for k, v := range s.adminIPs {
		v.checked = time.Time{}
		s.adminIPs[k] = v
	}
	s.adminIPMu.Unlock()
}

// --- A: availability at sync ----------------------------------------------------

func TestSyncUsesTheLastGoodAnswerWhenDNSFails(t *testing.T) {
	f := installDNS(t, &dnsFake{table: map[string][]string{"app.example.test": {"203.0.113.60"}, "caddy": {"172.18.0.2"}}, fail: map[string]bool{}})
	e := newSecEnv(t)
	addNode(t, e, "http://caddy:2019")
	// A save resolves the name (and keeps the answer).
	if msg := e.s.validateRawRouteForUser(aliceUser(e), &models.RawRoute{Label: "a", Enabled: true, JSONData: rpRoute("app.example.test:80", "")}); msg != "" {
		t.Fatalf("save: %s", msg)
	}
	time.Sleep(2500 * time.Millisecond) // the answers are written shortly after
	f.mu.Lock()
	delete(f.table, "app.example.test")
	f.fail["app.example.test"] = true // SERVFAIL from now on
	f.mu.Unlock()
	time.Sleep(11 * time.Second) // past the shared lookup cache
	row := tenantRaw(e, 1, "a.example.test", "app.example.test:80")
	if out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(true), nil, nil, []models.RawRoute{row})); !strings.Contains(out, "a.example.test") {
		t.Errorf("SERVFAIL at sync with an earlier answer dropped the site: %s", out)
	}
	// After a restart too (the answers are in the settings table).
	s2 := &Server{DB: e.db, Caddy: e.s.Caddy, Templates: e.s.Templates, healthFailures: map[int64]int{}, appHealth: map[int64]appHealthEntry{}}
	if out := deployedJSON(s2.buildMergedRoutesG(s2.newTenantGuard(true), nil, nil, []models.RawRoute{row})); !strings.Contains(out, "a.example.test") {
		t.Errorf("after a restart, SERVFAIL at sync with an earlier answer dropped the site: %s", out)
	}
	// The earlier answer is checked against today's admin addresses.
	f.set("caddy", "203.0.113.60")
	expireAdminIPs(s2)
	if out := deployedJSON(s2.buildMergedRoutesG(s2.newTenantGuard(true), nil, nil, []models.RawRoute{tenantRaw(e, 2, "b.example.test", "app.example.test:2019")})); strings.Contains(out, "b.example.test") {
		t.Errorf("an earlier answer that is now an admin address was deployed: %s", out)
	}
	// A save while the resolver answers SERVFAIL is judged by the earlier
	// answer too: the admin port on it is refused, another port allowed.
	if msg := s2.validateRawRouteForUser(aliceUser(e), &models.RawRoute{Label: "a", Enabled: true, JSONData: rpRoute("app.example.test:2019", "")}); msg == "" {
		t.Errorf("save while the name fails: the earlier answer (now an admin address) was not checked")
	}
	if msg := s2.validateRawRouteForUser(aliceUser(e), &models.RawRoute{Label: "a", Enabled: true, JSONData: rpRoute("app.example.test:80", "")}); msg != "" {
		t.Errorf("save while the name fails, other port: %q", msg)
	}
}

// A resolver that answers SERVFAIL for a name with no earlier answer (as
// systemd-resolved does for single-label names) does not block a save; a
// lookup that times out still does (the user retries).
func TestSaveAllowsANameTheResolverAnswersWithAnError(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{}, fail: map[string]bool{"intranet": true}, hang: map[string]bool{"slow.example.test": true}})
	e := newSecEnv(t)
	if msg := e.s.validateRawRouteForUser(aliceUser(e), &models.RawRoute{Label: "a", Enabled: true, JSONData: rpRoute("intranet:8080", "")}); msg != "" {
		t.Errorf("SERVFAIL at save with no history refused the save: %q", msg)
	}
	if msg := e.s.validateRawRouteForUser(aliceUser(e), &models.RawRoute{Label: "b", Enabled: true, JSONData: rpRoute("slow.example.test:80", "")}); !strings.Contains(msg, "could not be resolved in time") {
		t.Errorf("a lookup that timed out at save was not refused: %q", msg)
	}
}

func TestSyncAllowsANameWithNoHistoryWhenDNSFailsAndLogsIt(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{}, fail: map[string]bool{"never.example.test": true}})
	e := newSecEnv(t)
	row := tenantRaw(e, 1, "a.example.test", "never.example.test:80")
	for i := 0; i < 2; i++ {
		if out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(true), nil, nil, []models.RawRoute{row})); !strings.Contains(out, "a.example.test") {
			t.Errorf("SERVFAIL at sync with no history dropped the site: %s", out)
		}
	}
	var n int
	_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE actor = 'system' AND action = 'tenant_guard_name_unverified' AND detail LIKE '%never.example.test%'`).Scan(&n)
	if n != 1 {
		t.Errorf("unverified notes: %d, want 1 (once per change)", n)
	}
}

func TestOwnerBacklogWithNoHistoryIsDeployedUnverified(t *testing.T) {
	f := &dnsFake{table: map[string][]string{"seeded.example.test": {"203.0.113.65"}}, hang: map[string]bool{}}
	installDNS(t, f)
	e := newSecEnv(t)
	// seeded.example.test has an earlier answer; queued.example.test none.
	if msg := e.s.validateRawRouteForUser(aliceUser(e), &models.RawRoute{Label: "s", Enabled: true, JSONData: rpRoute("seeded.example.test:80", "")}); msg != "" {
		t.Fatalf("seed: %s", msg)
	}
	f.mu.Lock()
	f.hang["seeded.example.test"] = true
	f.hang["queued.example.test"] = true
	var ups []string
	for i := 0; i < 32; i++ {
		n := fmt.Sprintf("busy%d.example.test", i)
		f.hang[n] = true
		ups = append(ups, `{"dial":"`+n+`:80"}`)
	}
	f.mu.Unlock()
	time.Sleep(11 * time.Second) // past the shared lookup cache
	alice := ownerNull(e.ids["alice"])
	raws := []models.RawRoute{
		{ID: 1, Label: "busy", Enabled: true, OwnerID: alice, JSONData: `{"match":[{"host":["busy.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[` + strings.Join(ups, ",") + `]}]}`},
		tenantRaw(e, 2, "queued-row.example.test", "queued.example.test:80"),
		tenantRaw(e, 3, "seeded-row.example.test", "seeded.example.test:80"),
	}
	out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(true), nil, nil, raws))
	// Round 6: with no earlier answer it is deployed unverified (as before
	// the check), noted, and judged again by a follow-up sync.
	if !strings.Contains(out, "queued-row.example.test") {
		t.Errorf("a row waiting behind its owner's own backlog, with no earlier answer, was dropped")
	}
	var n int
	_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'tenant_guard_name_unverified' AND detail LIKE '%queued.example.test%'`).Scan(&n)
	if n != 1 {
		t.Errorf("unverified notes for the queued name: %d, want 1", n)
	}
	if !strings.Contains(out, "seeded-row.example.test") {
		t.Errorf("a row waiting behind its owner's own backlog, with an earlier answer, was dropped")
	}
}

// --- B: active health check port -------------------------------------------------

func TestHealthCheckPortIsHeldToTheAdminPort(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{"pubadmin.example.test": {"203.0.113.2"}}})
	e := newSecEnv(t)
	addNode(t, e, "http://pubadmin.example.test:2019")
	hc := func(active string) string {
		return rpRoute("203.0.113.2:8080", `,"health_checks":{"active":{`+active+`}}`)
	}
	if why := refused(t, e, rpRoute("203.0.113.2:8080", "")); why != "" {
		t.Fatalf("baseline: %s", why)
	}
	for _, a := range []string{`"port":2019`, `"port":2019,"uri":"/config/"`} {
		if why := refused(t, e, hc(a)); why == "" {
			t.Errorf("health check %s on a public admin address: allowed", a)
		}
	}
	for _, a := range []string{`"port":8081`, `"upstream":"203.0.113.9:80","port":2019`} {
		if why := refused(t, e, hc(a)); why != "" {
			t.Errorf("health check %s: refused: %s", a, why)
		}
	}
	if why := refused(t, e, hc(`"upstream":"203.0.113.2:2019"`)); why == "" {
		t.Errorf("health check upstream on the admin port: allowed")
	}
	// At sync, the active check is left out and the site stays.
	row := models.RawRoute{ID: 1, Label: "hc", Enabled: true, OwnerID: ownerNull(e.ids["alice"]), JSONData: hc(`"port":2019`)}
	out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(false), nil, nil, []models.RawRoute{row}))
	if !strings.Contains(out, "203.0.113.2:8080") || strings.Contains(out, `"active"`) {
		t.Errorf("sync: want the site without its active check: %s", out)
	}
}

// --- C: TLS server name ------------------------------------------------------------

func TestTLSServerNameMayNotNameAnAdminEndpoint(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{"pubadmin.example.test": {"203.0.113.2"}}})
	e := newSecEnv(t)
	addNode(t, e, "https://pubadmin.example.test")
	tls := func(sn string) string {
		return rpRoute("203.0.113.9:443", `,"transport":{"protocol":"http","tls":{"server_name":"`+sn+`"}}`)
	}
	for _, sn := range []string{"pubadmin.example.test", "PubAdmin.Example.Test.", "{http.request.header.X-Sni}"} {
		if why := refused(t, e, tls(sn)); why == "" {
			t.Errorf("server_name %q: allowed", sn)
		}
	}
	for _, sn := range []string{"app.example.test", "{http.request.host}"} {
		if why := refused(t, e, tls(sn)); why != "" {
			t.Errorf("server_name %q: refused: %s", sn, why)
		}
	}
}

// --- D: admin addresses as a union; pruning; admin names as tenant hosts -----------

func TestAdminAddressesAreAUnionUntilTheServerIsRemoved(t *testing.T) {
	f := installDNS(t, &dnsFake{table: map[string][]string{"caddy": {"172.18.0.2"}}})
	e := newSecEnv(t)
	addNode(t, e, "http://caddy:2019")
	_ = e.s.adminHostSet()
	f.set("caddy", "172.18.0.3") // the container got a new address
	expireAdminIPs(e.s)
	for _, d := range []string{"172.18.0.2:80", "172.18.0.3:80"} {
		if why := refused(t, e, rpRoute(d, "")); why == "" {
			t.Errorf("%s (a current or earlier address of the admin name): allowed", d)
		}
	}
	// The server is removed: its name's addresses are forgotten.
	if _, err := e.db.Exec(`DELETE FROM caddy_servers WHERE admin_url = ?`, "http://caddy:2019"); err != nil {
		t.Fatal(err)
	}
	_ = e.s.adminHostSet()
	if raw, _ := models.GetSetting(e.db, "tenant_guard_admin_endpoint_ips"); strings.Contains(raw, "caddy") {
		t.Errorf("a removed server's admin name is still stored: %s", raw)
	}
	if why := refused(t, e, rpRoute("172.18.0.2:80", "")); why != "" {
		t.Errorf("after the server was removed, its old address is still refused: %s", why)
	}
}

func TestTenantHostsMayNotBeAnAdminEndpointName(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{"admin.edge.example.test": {"203.0.113.2"}}})
	e := newSecEnv(t)
	addNode(t, e, "https://admin.edge.example.test")
	alice := aliceUser(e)
	if msg := e.s.validateRawRouteForUser(alice, &models.RawRoute{Label: "r", Enabled: true, JSONData: strings.Replace(rpRoute("203.0.113.9:80", ""), "t.example.test", "Admin.Edge.Example.Test.", 1)}); msg == "" {
		t.Errorf("Advanced route on the admin name: allowed")
	}
	if msg := e.s.validateRawRouteForUser(alice, &models.RawRoute{Label: "r", Enabled: true, JSONData: strings.Replace(rpRoute("203.0.113.9:80", ""), "t.example.test", "*.edge.example.test", 1)}); msg == "" {
		t.Errorf("Advanced route on a wildcard covering the admin name: allowed")
	}
	rd := models.RedirectionHost{Domains: "admin.edge.example.test", ForwardScheme: "https", ForwardDomain: "b.example.test", ForwardHTTPCode: 301, Enabled: true}
	if msg := e.s.validateRedirectionForUser(alice, &rd); msg == "" {
		t.Errorf("redirect on the admin name: allowed")
	}
	p := models.ProxyHost{Domains: "admin.edge.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true}
	if msg := e.s.validateProxyUpstreamsForUser(alice, &p); msg == "" {
		t.Errorf("proxy host on the admin name: allowed")
	}
	row := tenantRaw(e, 1, "admin.edge.example.test", "203.0.113.9:80")
	if out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(false), nil, nil, []models.RawRoute{row})); strings.Contains(out, "admin.edge.example.test") {
		t.Errorf("sync deployed a stored route on the admin name: %s", out)
	}
	if msg := e.s.validateRawRouteForUser(alice, &models.RawRoute{Label: "r", Enabled: true, JSONData: strings.Replace(rpRoute("203.0.113.9:80", ""), "t.example.test", "other.edge.example.test", 1)}); msg != "" {
		t.Errorf("another host under the same domain: refused: %s", msg)
	}
}

// --- F: while an admin name was never answered, its admin port ---------------------

func TestSaveRefusesTheAdminPortWhileAnAdminNameIsUnanswered(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{}, fail: map[string]bool{"flaky.example.test": true}})
	e := newSecEnv(t)
	addNode(t, e, "http://flaky.example.test:2019")
	if msg := e.s.validateRawRouteForUser(aliceUser(e), &models.RawRoute{Label: "r", Enabled: true, JSONData: rpRoute("203.0.113.50:2019", "")}); msg == "" {
		t.Errorf("save of a public address on the unanswered endpoint's admin port: allowed")
	}
	if msg := e.s.validateRawRouteForUser(aliceUser(e), &models.RawRoute{Label: "r", Enabled: true, JSONData: rpRoute("203.0.113.50:8080", "")}); msg != "" {
		t.Errorf("another port: refused: %s", msg)
	}
	row := tenantRaw(e, 1, "a.example.test", "203.0.113.50:2019")
	if out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(true), nil, nil, []models.RawRoute{row})); !strings.Contains(out, "a.example.test") {
		t.Errorf("sync dropped a stored row for it: %s", out)
	}
}
