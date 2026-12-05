// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1004 review round 2.

// --- item 1: request header operations on "*" ------------------------------

// Caddy's request header "replace" (and add/set) keyed by "*" acts on every
// header value — the Host entry ApplyToRequest puts in the map included.
func TestTenantRequestHeaderWildcardIsRefused(t *testing.T) {
	e := newSecEnv(t)
	wild := func(op, val string) string {
		return `{"request":{"` + op + `":{"*":` + val + `}}}`
	}
	replaceAll := `[{"search_regexp":".*","replace":"10.77.0.2:2019"}]`
	bad := map[string]string{
		"reverse_proxy replace * (the PoC)": `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"internalapp:2019"}],"headers":` + wild("replace", replaceAll) + `}]}`,
		"headers handler replace *":         `{"handle":[{"handler":"headers",` + strings.TrimSuffix(strings.TrimPrefix(wild("replace", replaceAll), "{"), "}") + `},{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}]}]}`,
		"reverse_proxy replace * plain":     `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}],"headers":` + wild("replace", `[{"search":"a","replace":"b"}]`) + `}]}`,
		"reverse_proxy set *":               `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}],"headers":` + wild("set", `["x"]`) + `}]}`,
		"reverse_proxy add *":               `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}],"headers":` + wild("add", `["x"]`) + `}]}`,
		"headers handler replace * spaced":  `{"handle":[{"handler":"headers","request":{"replace":{" * ":[{"search":"a","replace":"b"}]}}}]}`,
		"in a subroute":                     `{"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"headers","request":{"replace":{"*":[{"search":"a","replace":"b"}]}}}]}]}]}`,
		"in handle_response":                `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}],"handle_response":[{"routes":[{"handle":[{"handler":"headers","request":{"replace":{"*":[{"search":"a","replace":"b"}]}}},{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.6:80"}]}]}]}]}]}`,
		"request ops not an object":         `{"handle":[{"handler":"headers","request":{"replace":[{"search":"a","replace":"b"}]}}]}`,
	}
	for name, js := range bad {
		if why := e.s.tenantRouteViolation(decodeRoute(t, js)); why == "" {
			t.Errorf("%s: allowed: %s", name, js)
		}
	}
	good := map[string]string{
		// header * http:// https:// — the common response rewrite.
		"response replace *":         `{"handle":[{"handler":"headers","response":{"replace":{"*":[{"search":"http://","replace":"https://"}]}}}]}`,
		"reverse_proxy response *":   `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}],"headers":{"response":{"replace":{"*":[{"search":"http://","replace":"https://"}]}}}}]}`,
		"request delete *":           `{"handle":[{"handler":"headers","request":{"delete":["*"]}}]}`,
		"request delete Host":        `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}],"headers":{"request":{"delete":["Host","X-*"]}}}]}`,
		"request replace other name": `{"handle":[{"handler":"headers","request":{"replace":{"X-Forwarded-Proto":[{"search":"http","replace":"https"}]}}}]}`,
	}
	for name, js := range good {
		if why := e.s.tenantRouteViolation(decodeRoute(t, js)); why != "" {
			t.Errorf("%s: wrongly refused: %s", name, why)
		}
	}
}

// --- item 2a: request-host placeholders as a Host value --------------------

func TestTenantHostSetToTheRequestHostIsAllowed(t *testing.T) {
	e := newSecEnv(t)
	for _, v := range []string{"{http.request.host}", "{http.request.hostport}", "{host}", "{hostport}"} {
		for name, js := range map[string]string{
			"headers handler": `{"handle":[{"handler":"headers","request":{"set":{"Host":["` + v + `"]}}},{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}]}]}`,
			"reverse_proxy":   `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}],"headers":{"request":{"set":{"Host":["` + v + `"]}}}}]}`,
		} {
			if why := e.s.tenantRouteViolation(decodeRoute(t, js)); why != "" {
				t.Errorf("%s, Host %s: wrongly refused: %s", name, v, why)
			}
		}
	}
	// Only the whole value; anything else with a placeholder stays refused,
	// and so do the addresses the rules refuse.
	for _, v := range []string{"{http.request.host}:2019", "x{host}", "{http.request.header.X-Host}", "{http.request.host.labels.0}", "{ host}", "localhost", "127.0.0.1:2019", "localhost:2019"} {
		js := `{"handle":[{"handler":"headers","request":{"set":{"Host":["` + v + `"]}}}]}`
		if why := e.s.tenantRouteViolation(decodeRoute(t, js)); why == "" {
			t.Errorf("Host %q: allowed", v)
		}
	}
	// {host} and {hostport} are no request placeholders in JSON: a map
	// handler naming them as a destination would give them any value.
	for _, d := range []string{"{host}", "{hostport}"} {
		js := `{"handle":[{"handler":"map","source":"{http.request.host}","destinations":["` + d + `"],"defaults":["localhost:2019"]},{"handler":"headers","request":{"set":{"Host":["{host}"]}}}]}`
		if why := e.s.tenantRouteViolation(decodeRoute(t, js)); why == "" {
			t.Errorf("map destination %s: allowed", d)
		}
	}
	if why := e.s.tenantRouteViolation(decodeRoute(t, `{"handle":[{"handler":"map","source":"{http.request.host}","destinations":["{my_var}"],"defaults":["x"]}]}`)); why != "" {
		t.Errorf("an ordinary map handler was refused: %s", why)
	}
	// The proxy host fields that set Host take the same values.
	alice := &models.User{ID: e.ids["alice"], Role: models.RoleUser}
	for _, p := range []models.ProxyHost{
		{Domains: "h.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true, CustomReqHeaders: `{"Host":"{http.request.host}"}`},
		{Domains: "h.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true, UpstreamHostOverride: "{http.request.host}"},
	} {
		if msg := e.s.validateProxyUpstreamsForUser(alice, &p); msg != "" {
			t.Errorf("proxy host with Host {http.request.host} refused: %s", msg)
		}
	}
}

// --- item 2b: a stored row loses only the Host operation --------------------

func TestStoredTenantHostOperationsAreLeftOutNotTheSite(t *testing.T) {
	e := newSecEnv(t)
	alice := ownerNull(e.ids["alice"])
	host := func(id int64, f func(*models.ProxyHost)) models.ProxyHost {
		p := models.ProxyHost{ID: id, ServerID: 1, Domains: fmt.Sprintf("h%d.example.test", id), ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080,
			Enabled: true, OwnerID: alice, CustomRespHeaders: `{"X-Keep":"yes"}`}
		f(&p)
		return p
	}
	cases := map[string]models.ProxyHost{
		"custom Host header":      host(1, func(p *models.ProxyHost) { p.CustomReqHeaders = `{"Host":"localhost:2019","X-Keep-Req":"1"}` }),
		"rename onto Host":        host(2, func(p *models.ProxyHost) { p.ReqHeaderRename = "X-Real-Host: Host" }),
		"replace in Host":         host(3, func(p *models.ProxyHost) { p.ReqHeaderReplace = "Host|^.*$|localhost:2019\nX-Keep-Rq|a|b" }),
		"upstream Host override":  host(4, func(p *models.ProxyHost) { p.UpstreamHostOverride = "127.0.0.1:2019" }),
		"placeholder header name": host(5, func(p *models.ProxyHost) { p.CustomReqHeaders = `{"{http.request.header.X}":"localhost:2019"}` }),
		"replace in every header": host(7, func(p *models.ProxyHost) { p.ReqHeaderReplace = "*|^.*$|localhost:2019" }),
	}
	userAlice := &models.User{ID: e.ids["alice"], Role: models.RoleUser}
	for name, p := range cases {
		if msg := e.s.validateProxyUpstreamsForUser(userAlice, &p); msg == "" {
			t.Errorf("%s: accepted at save", name)
		}
		out := e.s.buildMergedRoutes([]models.ProxyHost{p}, nil, nil)
		b, _ := json.Marshal(out)
		got := string(b)
		if !strings.Contains(got, p.Domains) {
			t.Errorf("%s: the whole site was left out: %s", name, got)
			continue
		}
		for _, leak := range []string{"localhost:2019", "127.0.0.1:2019", `"Host":["{http.request.header`, "http.request.header.X}"} {
			if strings.Contains(got, leak) {
				t.Errorf("%s: the offending Host operation was deployed (%s): %s", name, leak, got)
			}
		}
		if !strings.Contains(got, "X-Keep") {
			t.Errorf("%s: other header operations were dropped too: %s", name, got)
		}
	}
	// An administrator's middleware profile that sets Host for the hosts
	// using it (merged into the tenant's host at sync): the tenant's site
	// is still served, without that Host.
	p := host(6, func(*models.ProxyHost) {})
	applyProfileToHost(&p, &models.MiddlewareProfile{Name: "p", CustomReqHeaders: `{"Host":"localhost","X-Profile":"1"}`})
	b, _ := json.Marshal(e.s.buildMergedRoutes([]models.ProxyHost{p}, nil, nil))
	if got := string(b); !strings.Contains(got, p.Domains) || strings.Contains(got, `"localhost"`) || !strings.Contains(got, "X-Profile") {
		t.Errorf("profile Host header: %s", got)
	}
}

// --- item 3: the admin endpoint by any of its names and addresses ----------

// fakeDNS replaces the guard's resolver for a test.
func fakeDNS(t *testing.T, table map[string][]string) *sync.Map {
	t.Helper()
	down := &sync.Map{}
	old := lookupIPAddrs
	lookupIPAddrs = func(_ context.Context, host string) ([]net.IPAddr, error) {
		if _, ok := down.Load("all"); ok {
			return nil, errors.New("dns down")
		}
		ips, ok := table[strings.ToLower(strings.TrimRight(host, "."))]
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		var out []net.IPAddr
		for _, s := range ips {
			out = append(out, net.IPAddr{IP: net.ParseIP(s)})
		}
		return out, nil
	}
	t.Cleanup(func() { lookupIPAddrs = old })
	return down
}

func TestTenantAddressesRefuseTheAdminEndpointByAnyName(t *testing.T) {
	down := fakeDNS(t, map[string][]string{
		"caddy":            {"172.18.0.2"},
		"caddyui-caddy":    {"172.18.0.2"},
		"internalapp":      {"172.18.0.2"},
		"app.example.test": {"172.18.0.9"},
		"dual":             {"172.18.0.9", "172.18.0.2"},
	})
	e := newSecEnv(t)
	if _, err := models.CreateCaddyServer(e.db, &models.CaddyServer{Name: "docker", AdminURL: "http://caddy:2019", Type: models.CaddyServerTypeManaged}); err != nil {
		t.Fatal(err)
	}
	rp := func(extra string) string {
		return `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}]` + extra + `}]}`
	}
	bad := map[string]string{
		"bridge IP":                 `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"172.18.0.2:2019"}]}]}`,
		"bridge IP other port":      `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"172.18.0.2:80"}]}]}`,
		"IPv4-mapped bridge IP":     `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"[::ffff:172.18.0.2]:2019"}]}]}`,
		"container name":            `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"caddyui-caddy:2019"}]}]}`,
		"another alias":             `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"internalapp:2019"}]}]}`,
		"trailing dot":              `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"caddy.:2019"}]}]}`,
		"upper case, trailing dots": `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"CADDY..:2019"}]}]}`,
		"one of several addresses":  `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"dual:80"}]}]}`,
		"network_proxy by name":     rp(`,"transport":{"protocol":"http","network_proxy":{"from":"url","url":"http://caddyui-caddy:2019"}}`),
		"forward_proxy_url by IP":   rp(`,"transport":{"protocol":"http","forward_proxy_url":"http://172.18.0.2:2019"}`),
		"Host override by name":     rp(`,"headers":{"request":{"set":{"Host":["caddyui-caddy:2019"]}}}`),
		"health check upstream":     rp(`,"health_checks":{"active":{"upstream":"caddy.:2019"}}`),
	}
	for name, js := range bad {
		if why := e.s.tenantRouteViolation(decodeRoute(t, js)); why == "" {
			t.Errorf("%s: allowed: %s", name, js)
		}
	}
	good := map[string]string{
		"another container": `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"app.example.test:8080"}]}]}`,
		"its IP":            `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"172.18.0.9:8080"}]}]}`,
		"unresolvable name": `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"backend.invalid:8080"}]}]}`,
	}
	for name, js := range good {
		if why := e.s.tenantRouteViolation(decodeRoute(t, js)); why != "" {
			t.Errorf("%s: wrongly refused: %s", name, why)
		}
	}

	// A node whose admin name does not resolve (here) is still refused by
	// that name, in any case and with trailing dots.
	if _, err := models.CreateCaddyServer(e.db, &models.CaddyServer{Name: "far", AdminURL: "http://Edge-Node.invalid.:2019", Type: models.CaddyServerTypeManaged}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"edge-node.invalid:2019", "EDGE-NODE.INVALID.:80", "edge-node.invalid..:2019"} {
		js := `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"` + d + `"}]}]}`
		if why := e.s.tenantRouteViolation(decodeRoute(t, js)); why == "" {
			t.Errorf("%s: allowed", d)
		}
	}

	// Save (UI and REST) and sync.
	js := `{"match":[{"host":["alice.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"caddyui-caddy:2019"}]}]}`
	if rec := e.do(t, "alice", http.MethodPost, "/raw-routes", url.Values{"label": {"x"}, "json_data": {js}, "enabled": {"on"}}); rec.Code == http.StatusSeeOther {
		t.Errorf("UI save of a route to the admin's container name was accepted")
	}
	if rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "x", "json_data": js, "enabled": true}); rec.Code != http.StatusBadRequest {
		t.Errorf("REST save: %d %s", rec.Code, rec.Body.String())
	}
	stored := models.RawRoute{ID: 77, Label: "x", JSONData: js, Enabled: true, OwnerID: ownerNull(e.ids["alice"])}
	if b, _ := json.Marshal(e.s.buildMergedRoutes(nil, nil, []models.RawRoute{stored})); strings.Contains(string(b), "caddyui-caddy") {
		t.Errorf("sync deployed a stored route to the admin's container name: %s", b)
	}

	// DNS fails later: the last addresses the admin name resolved to are
	// still refused.
	down.Store("all", true)
	e.s.adminIPMu.Lock()
	for k, v := range e.s.adminIPs {
		v.checked = v.checked.Add(-adminIPRefresh * 2)
		e.s.adminIPs[k] = v
	}
	e.s.adminIPMu.Unlock()
	if why := e.s.tenantRouteViolation(decodeRoute(t, bad["bridge IP"])); why == "" {
		t.Errorf("with DNS down, the admin endpoint's last known address was allowed")
	}
}

// --- item 4: one Activity Log entry per change of a row's state -------------

func TestTenantRowsSkippedOrAlteredAtSyncAreLogged(t *testing.T) {
	e := newSecEnv(t)
	alice := ownerNull(e.ids["alice"])
	p := models.ProxyHost{Domains: "logged.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080, Enabled: true, CustomReqHeaders: `{"Host":"localhost:2019"}`}
	pid, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &p)
	if err != nil {
		t.Fatal(err)
	}
	rr := models.RawRoute{Label: "lbl", JSONData: `{"match":[{"host":["raw.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:2019"}]}]}`, Enabled: true}
	rid, err := models.CreateRawRoute(e.db, 1, e.ids["alice"], &rr)
	if err != nil {
		t.Fatal(err)
	}
	build := func() {
		ph, _ := models.GetProxyHost(e.db, pid)
		raw, _ := models.GetRawRoute(e.db, rid)
		ph.OwnerID, raw.OwnerID = alice, alice
		e.s.buildMergedRoutesG(e.s.newTenantGuard(true), []models.ProxyHost{*ph}, nil, []models.RawRoute{*raw})
	}
	count := func(action, target string) int {
		var n int
		_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = ? AND target = ?`, action, target).Scan(&n)
		return n
	}
	for i := 0; i < 3; i++ {
		build()
	}
	if n := count("tenant_route_altered", fmt.Sprintf("proxy:%d", pid)); n != 1 {
		t.Errorf("altered proxy host: %d entries, want 1", n)
	}
	if n := count("tenant_route_skipped", fmt.Sprintf("raw:%d", rid)); n != 1 {
		t.Errorf("skipped Advanced route: %d entries, want 1", n)
	}
	var detail string
	_ = e.db.QueryRow(`SELECT detail FROM activity_log WHERE action = 'tenant_route_altered'`).Scan(&detail)
	if strings.Contains(detail, "2019") || strings.Contains(detail, "localhost") {
		t.Errorf("the entry carries the row's values: %s", detail)
	}
	// Fixed: one entry saying so, then nothing more.
	if _, err := e.db.Exec(`UPDATE proxy_hosts SET custom_req_headers = '' WHERE id = ?`, pid); err != nil {
		t.Fatal(err)
	}
	build()
	build()
	if n := count("tenant_route_restored", fmt.Sprintf("proxy:%d", pid)); n != 1 {
		t.Errorf("restored proxy host: %d entries, want 1", n)
	}
}

// --- item 5: the reported key is stable --------------------------------------

func TestTenantJSONKeyProblemReportsAStableKey(t *testing.T) {
	route := decodeRoute(t, `{"handle":[{"handler":"static_response","Zeta":1,"Mid":2,"Alpha":3,"Beta":4}]}`)
	for i := 0; i < 50; i++ {
		if why := tenantJSONKeyProblem(route); !strings.Contains(why, `"Alpha"`) {
			t.Fatalf("run %d reported another key: %s", i, why)
		}
	}
	if q := quoteKey(strings.Repeat("A", 60)); !strings.HasSuffix(q, `"...`) || strings.ContainsRune(q, '…') {
		t.Errorf("long key quoted as %s", q)
	}
}
