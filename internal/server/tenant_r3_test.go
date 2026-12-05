// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1004 review round 3.

// dnsFake is a resolver for the guard: a table, names that hang until the
// caller gives up, names that fail, and a count of lookups per name.
type dnsFake struct {
	mu    sync.Mutex
	table map[string][]string
	hang  map[string]bool
	fail  map[string]bool
	delay map[string]time.Duration
	calls map[string]int
	// answered is when a name in the table was last answered.
	answered map[string]time.Time
}

func installDNS(t *testing.T, f *dnsFake) *dnsFake {
	t.Helper()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	old := lookupIPAddrs
	lookupIPAddrs = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		h := strings.ToLower(strings.TrimRight(host, "."))
		f.mu.Lock()
		f.calls[h]++
		hang, fail, delay := f.hang[h], f.fail[h], f.delay[h]
		ips, ok := f.table[h]
		f.mu.Unlock()
		if delay > 0 {
			time.Sleep(delay)
		}
		if hang {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if fail {
			return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
		}
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		var out []net.IPAddr
		for _, s := range ips {
			out = append(out, net.IPAddr{IP: net.ParseIP(s)})
		}
		f.mu.Lock()
		if f.answered == nil {
			f.answered = map[string]time.Time{}
		}
		f.answered[h] = time.Now()
		f.mu.Unlock()
		return out, nil
	}
	t.Cleanup(func() { lookupIPAddrs = old })
	return f
}

func (f *dnsFake) count(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[name]
}

func (f *dnsFake) set(name string, ips ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.table[name] = ips
	delete(f.fail, name)
	delete(f.hang, name)
}

func addNode(t *testing.T, e *secEnv, adminURL string) {
	t.Helper()
	if _, err := models.CreateCaddyServer(e.db, &models.CaddyServer{Name: adminURL, AdminURL: adminURL, Type: models.CaddyServerTypeManaged}); err != nil {
		t.Fatal(err)
	}
}

func rpRoute(dial, extra string) string {
	return `{"match":[{"host":["t.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"` + dial + `"}]` + extra + `}]}`
}

func refused(t *testing.T, e *secEnv, js string) string {
	t.Helper()
	return e.s.tenantRouteViolation(decodeRoute(t, js))
}

// --- item 1: resolvers and other addresses Caddy connects to ---------------

func TestTenantUpstreamResolverIsAdminOnly(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{"caddy": {"10.77.0.2"}}})
	e := newSecEnv(t)
	addNode(t, e, "http://caddy:2019")
	res := func(addrs string) string {
		return rpRoute("203.0.113.9:80", `,"transport":{"protocol":"http","resolver":{"addresses":[`+addrs+`]}}`)
	}
	for name, js := range map[string]string{
		"loopback resolver":           res(`"udp/127.0.0.1:53"`),
		"admin name over tcp":         res(`"tcp/caddy:2019"`),
		"admin IP":                    res(`"10.77.0.2"`),
		"a public resolver":           res(`"203.0.113.53:53"`),
		"TLS CA endpoint loopback":    rpRoute("203.0.113.9:443", `,"transport":{"protocol":"http","tls":{"ca":{"provider":"http","endpoints":["http://127.0.0.1:2019/config/"]}}}`),
		"TLS CA endpoint in lazy":     rpRoute("203.0.113.9:443", `,"transport":{"protocol":"http","tls":{"ca":{"provider":"lazy","backend":{"provider":"http","endpoints":["http://caddy:2019/"]}}}}`),
		"TLS CA endpoint admin IP":    rpRoute("203.0.113.9:443", `,"transport":{"protocol":"http","tls":{"ca":{"provider":"http","endpoints":["https://10.77.0.2:2019/"]}}}`),
		"TLS CA endpoints unreadable": rpRoute("203.0.113.9:443", `,"transport":{"protocol":"http","tls":{"ca":{"provider":"http","endpoints":"http://x/"}}}`),
	} {
		if why := refused(t, e, js); why == "" {
			t.Errorf("%s: allowed: %s", name, js)
		}
	}
	if why := refused(t, e, rpRoute("203.0.113.9:443", `,"transport":{"protocol":"http","tls":{"ca":{"provider":"http","endpoints":["https://pki.example.test/ca.pem"]}}}`)); why != "" {
		t.Errorf("a public TLS CA endpoint was refused: %s", why)
	}

	// The proxy host field: refused on save; at sync the host is served
	// with the system's resolver.
	alice := &models.User{ID: e.ids["alice"], Role: models.RoleUser}
	p := models.ProxyHost{ID: 3, Domains: "res.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true, OwnerID: ownerNull(e.ids["alice"]), DNSResolver: "203.0.113.53:53"}
	if msg := e.s.validateProxyUpstreamsForUser(alice, &p); msg == "" {
		t.Errorf("save: a custom upstream DNS resolver was accepted")
	}
	b, _ := json.Marshal(e.s.buildMergedRoutes([]models.ProxyHost{p}, nil, nil))
	if got := string(b); !strings.Contains(got, "res.example.test") || strings.Contains(got, "resolver") {
		t.Errorf("sync: want the host without its resolver: %s", got)
	}
}

// --- item 2: bounded lookups --------------------------------------------------

func TestTenantRowHostNameCap(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{}})
	e := newSecEnv(t)
	ups := func(n int) string {
		var parts []string
		for i := 0; i < n; i++ {
			parts = append(parts, fmt.Sprintf(`{"dial":"n%d.example.test:80"}`, i))
		}
		return `{"match":[{"host":["t.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[` + strings.Join(parts, ",") + `]}]}`
	}
	if why := refused(t, e, ups(32)); why != "" {
		t.Errorf("32 names: refused: %s", why)
	}
	if why := refused(t, e, ups(33)); why == "" {
		t.Errorf("33 names: allowed")
	}
	raw := models.RawRoute{ID: 5, Label: "many", JSONData: ups(33), Enabled: true, OwnerID: ownerNull(e.ids["alice"])}
	if b, _ := json.Marshal(e.s.buildMergedRoutes(nil, nil, []models.RawRoute{raw})); strings.Contains(string(b), "n32.example.test") {
		t.Errorf("sync deployed a row over the name cap")
	}
}

func TestTenantNamesAreResolvedOncePerSync(t *testing.T) {
	f := installDNS(t, &dnsFake{table: map[string][]string{"shared.example.test": {"203.0.113.40"}}})
	e := newSecEnv(t)
	alice := ownerNull(e.ids["alice"])
	var raws []models.RawRoute
	for i := 1; i <= 3; i++ {
		raws = append(raws, models.RawRoute{ID: int64(i), Label: "r", Enabled: true, OwnerID: alice,
			JSONData: fmt.Sprintf(`{"match":[{"host":["r%d.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"shared.example.test:80"}],"headers":{"request":{"set":{"Host":["shared.example.test"]}}},"health_checks":{"active":{"upstream":"shared.example.test:80"}}}]}`, i)})
	}
	b, _ := json.Marshal(e.s.buildMergedRoutes(nil, nil, raws))
	if strings.Count(string(b), "shared.example.test:80") < 3 {
		t.Fatalf("rows not deployed: %s", b)
	}
	if n := f.count("shared.example.test"); n != 1 {
		t.Errorf("shared.example.test looked up %d times in one build, want 1", n)
	}
}

func TestTenantSyncWithHangingDNSIsBounded(t *testing.T) {
	f := &dnsFake{table: map[string][]string{"ok.example.test": {"203.0.113.41"}}, hang: map[string]bool{}}
	for i := 0; i < 5; i++ {
		f.hang[fmt.Sprintf("hang%d.example.test", i)] = true
	}
	installDNS(t, f)
	e := newSecEnv(t)
	alice := ownerNull(e.ids["alice"])
	// The row whose name resolves comes last: its lookup must not wait for
	// the hanging ones (all names of a build are looked up in parallel).
	var raws []models.RawRoute
	for i := 0; i < 5; i++ {
		raws = append(raws, models.RawRoute{ID: int64(i + 1), Label: "h", Enabled: true, OwnerID: alice,
			JSONData: strings.Replace(rpRoute(fmt.Sprintf("hang%d.example.test:80", i), ""), "t.example.test", fmt.Sprintf("h%d.example.test", i), 1)})
	}
	raws = append(raws, models.RawRoute{ID: 100, Label: "ok", Enabled: true, OwnerID: alice, JSONData: rpRoute("ok.example.test:80", "")})
	start := time.Now()
	b, _ := json.Marshal(e.s.buildMergedRoutes(nil, nil, raws))
	took := time.Since(start)
	t.Logf("build with 5 hanging names took %v", took)
	if took > 4500*time.Millisecond {
		t.Errorf("a build with hanging DNS took %v, want at most the budget", took)
	}
	got := string(b)
	if !strings.Contains(got, "ok.example.test") {
		t.Errorf("the row whose name resolves was not deployed: %s", got)
	}
	// Round 5: at sync, a name whose lookup ran and timed out, with no
	// earlier answer, is deployed unverified (as before the check) and
	// noted; a save of it is refused.
	if strings.Count(got, "hang") != 5 {
		t.Errorf("rows whose names timed out at sync (no history) were not deployed unverified: %s", got)
	}
	var n int
	_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE actor = 'system' AND action = 'tenant_guard_name_unverified'`).Scan(&n)
	if n != 5 {
		t.Errorf("unverified notes: %d, want 5", n)
	}
	if msg := e.s.validateRawRouteForUser(&models.User{ID: e.ids["alice"], Role: models.RoleUser}, &models.RawRoute{Label: "n", Enabled: true, JSONData: rpRoute("hang0.example.test:80", "")}); !strings.Contains(msg, "could not be resolved in time") {
		t.Errorf("save of a name that does not resolve: %q", msg)
	}
}

func TestAdminNameLookupsAreSingleFlight(t *testing.T) {
	f := &dnsFake{table: map[string][]string{}, hang: map[string]bool{"slow-admin.example.test": true}}
	installDNS(t, f)
	e := newSecEnv(t)
	addNode(t, e, "http://slow-admin.example.test:2019")
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = e.s.adminHostSet() }()
	}
	wg.Wait()
	if n := f.count("slow-admin.example.test"); n != 1 {
		t.Errorf("8 concurrent deny-set builds looked the admin name up %d times, want 1", n)
	}
	if took := time.Since(start); took > 2500*time.Millisecond {
		t.Errorf("concurrent deny-set builds took %v", took)
	}
}

// --- item 3: a save fails closed until every admin name has resolved --------
// (round 4: only a save; a sync never drops stored rows for it)

func TestTenantPrivateAddressesWaitForAdminNamesToResolve(t *testing.T) {
	f := installDNS(t, &dnsFake{table: map[string][]string{"lan-app.example.test": {"10.20.0.9"}, "pub.example.test": {"203.0.113.50"}}, fail: map[string]bool{"node-b.example.test": true}})
	e := newSecEnv(t)
	addNode(t, e, "http://node-b.example.test:2019")
	for _, d := range []string{"10.20.0.5:2019", "10.20.0.5:8080", "lan-app.example.test:80", "[fd00::5]:80", "100.64.1.1:80"} {
		if why := e.s.validateTenantRoute(decodeRoute(t, rpRoute(d, ""))); why == "" {
			t.Errorf("%s: saved while an admin name has never resolved", d)
		}
	}
	for _, d := range []string{"203.0.113.9:80", "pub.example.test:443"} {
		if why := e.s.validateTenantRoute(decodeRoute(t, rpRoute(d, ""))); why != "" {
			t.Errorf("%s: public address refused: %s", d, why)
		}
	}
	var n int
	_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE actor = 'system' AND action LIKE 'tenant_guard_admin_unresolved%' AND detail LIKE '%node-b.example.test%'`).Scan(&n)
	if n != 1 {
		t.Errorf("Activity Log entries for the unresolved admin name: %d, want 1", n)
	}
	// It resolves: private addresses are checked as usual again, its own
	// address is denied, and that is noted once.
	f.set("node-b.example.test", "10.20.0.5")
	e.s.adminIPMu.Lock()
	for k, v := range e.s.adminIPs {
		v.checked = time.Time{}
		e.s.adminIPs[k] = v
	}
	e.s.adminIPMu.Unlock()
	if why := e.s.validateTenantRoute(decodeRoute(t, rpRoute("10.20.0.6:8080", ""))); why != "" {
		t.Errorf("after the admin name resolved, a private upstream is still refused: %s", why)
	}
	if why := refused(t, e, rpRoute("10.20.0.5:8080", "")); why == "" {
		t.Errorf("after the admin name resolved, its address is allowed")
	}
}

// --- item 4: public admin addresses -------------------------------------------

func TestTenantAdminAddressesPublicVersusPrivate(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{
		"admin.cdn.example":       {"198.51.100.10"},
		"site.cdn.example":        {"198.51.100.10"},
		"vps.example.net":         {"203.0.113.7"},
		"app.vps.example.net":     {"203.0.113.7"},
		"host.docker.internal":    {"172.17.0.1"},
		"other-host.docker.local": {"172.17.0.1"},
	}})
	e := newSecEnv(t)
	addNode(t, e, "https://admin.cdn.example:2019")   // behind a CDN / shared address
	addNode(t, e, "http://vps.example.net:2019")      // a public VPS
	addNode(t, e, "http://host.docker.internal:2019") // the Docker host gateway
	addNode(t, e, "http://198.51.100.20:2019")        // a literal public address
	allowed := []string{
		"site.cdn.example:443", "198.51.100.10:443", "198.51.100.10:8080",
		"203.0.113.7:3000", "app.vps.example.net:443",
		"198.51.100.20:443", // round 4: a literal public admin address too
	}
	for _, d := range allowed {
		if why := refused(t, e, rpRoute(d, "")); why != "" {
			t.Errorf("%s: refused: %s", d, why)
		}
	}
	if why := refused(t, e, rpRoute("203.0.113.7:3000", `,"headers":{"request":{"set":{"Host":["app.vps.example.net"]}}}`)); why != "" {
		t.Errorf("a Host without a port on a public admin address: refused: %s", why)
	}
	blocked := []string{
		"198.51.100.10:2019", "site.cdn.example:2019", "203.0.113.7:2019", "admin.cdn.example:443",
		"172.17.0.1:8080", "other-host.docker.local:80", "198.51.100.20:2019",
	}
	for _, d := range blocked {
		if why := refused(t, e, rpRoute(d, "")); why == "" {
			t.Errorf("%s: allowed", d)
		}
	}
	if why := refused(t, e, rpRoute("203.0.113.9:80", `,"headers":{"request":{"set":{"Host":["203.0.113.7:2019"]}}}`)); why == "" {
		t.Errorf("Host naming a public admin address and port: allowed")
	}
}

// --- item 5: previews note nothing ----------------------------------------------

func TestPreviewBuildsWriteNoActivityNotes(t *testing.T) {
	e := newSecEnv(t)
	p := models.ProxyHost{Domains: "prev.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080, Enabled: true, CustomReqHeaders: `{"Host":"localhost:2019"}`}
	id, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &p)
	if err != nil {
		t.Fatal(err)
	}
	count := func() int {
		var n int
		_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action LIKE 'tenant_route_%' AND target = ?`, fmt.Sprintf("proxy:%d", id)).Scan(&n)
		return n
	}
	proxies, _ := models.ListProxyHosts(e.db, 1, 0, true, nil)
	_ = e.s.validateProposedConfig(1, proxies, nil, nil, nil)
	if n := count(); n != 0 {
		t.Errorf("a preview wrote %d Activity Log note(s)", n)
	}
	_ = e.s.syncCaddy(1, false)
	if n := count(); n != 1 {
		t.Errorf("a sync wrote %d note(s), want 1", n)
	}
}

// --- item 6: header_up Host {upstream_hostport} ------------------------------------

func TestTenantHostSetToTheUpstreamAddressIsAllowed(t *testing.T) {
	e := newSecEnv(t)
	js := rpRoute("10.0.0.5:8443", `,"headers":{"request":{"set":{"Host":["{http.reverse_proxy.upstream.hostport}"]}}}`)
	if why := refused(t, e, js); why != "" {
		t.Errorf("Host {http.reverse_proxy.upstream.hostport}: refused: %s", why)
	}
	js = `{"handle":[{"handler":"map","source":"{http.request.host}","destinations":["{http.reverse_proxy.upstream.hostport}"],"defaults":["localhost:2019"]},{"handler":"headers","request":{"set":{"Host":["{http.reverse_proxy.upstream.hostport}"]}}},{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}]}]}`
	if why := refused(t, e, js); why == "" {
		t.Errorf("a map destination that sets {http.reverse_proxy.upstream.hostport}: allowed")
	}
}
