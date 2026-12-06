// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1043 round 4: request matcher sets outside a route's "match".
// reverse_proxy's load_balancing "retry_match" holds request matcher sets
// that Caddy evaluates per request to decide whether to try an upstream
// again. Without the checks a route's "match" gets, a non-admin could read
// Caddy's environment (the DNS API token) and any file one bit per request
// — ph(req, 'env.X') in an expression has no "{" for the placeholder check
// to see, and the account's own upstream counts the retries — and name a
// host Caddy refuses, which stops every later sync of the server.

// round4RetryMatchProbes are retry_match values a non-admin may not save,
// each a JSON list of matcher sets.
func round4RetryMatchProbes() map[string]string {
	return map[string]string{
		"host invalid xn--":       `[{"host":["xn--zz.r4.alice.test"]}]`,
		"host capital XN--":       `[{"host":["XN--ZZ.r4.alice.test"]}]`,
		"host repeated":           `[{"host":["a.r4.alice.test","A.r4.alice.test"]}]`,
		"not host invalid":        `[{"not":[{"host":["xn--zz.r4.alice.test"]}]}]`,
		"not not host repeated":   `[{"method":["GET"],"not":[{"not":[{"host":["b.r4.alice.test","B.r4.alice.test"]}]}]}]`,
		"expression host()":       `[{"expression":"host('xn--zz.r4.alice.test')"}]`,
		"expression host() twice": `[{"expression":"host('c.r4.alice.test', 'C.r4.alice.test')"}]`,
		"file matcher":            `[{"file":{"root":"/","try_files":["/etc/passwd"]}}]`,
		"file() in expression":    `[{"expression":"file('/etc/passwd')"}]`,
		"ph env":                  `[{"expression":"ph(req, 'env.RVSECRET').startsWith('s')"}]`,
		"ph env object form":      `[{"expression":{"expr":"ph(req, 'env.RVSECRET') == 'sekret'","name":"leak"}}]`,
		"ph env request guess":    `[{"expression":"ph(req, 'env.RVSECRET').startsWith(ph(req, 'http.request.uri.query.g'))"}]`,
		"ph file":                 `[{"expression":"ph(req, 'file./etc/hostname').startsWith('a')"}]`,
		"ph env in second set":    `[{"method":["POST"]},{"expression":"ph(req, 'env.RVSECRET') == 'x'"}]`,
	}
}

// round4ProbeHandler is a reverse_proxy handler with retries and this
// retry_match.
func round4ProbeHandler(dial, retryMatch string) string {
	return `{"handler":"reverse_proxy","upstreams":[{"dial":"` + dial + `"}],"load_balancing":{"retries":1,"retry_match":` + retryMatch + `}}`
}

// round4Where wraps a reverse_proxy handler in each place a route can hold
// one: the top-level route, a nested subroute, a subroute's errors routes,
// and the routes of a reverse_proxy or intercept handle_response entry.
// Each result is one route matching host.
func round4Where(host, rp string) map[string]string {
	top := func(handle string) string {
		return `{"match":[{"host":["` + host + `"]}],"handle":[` + handle + `]}`
	}
	return map[string]string{
		"top level":                 top(rp),
		"subroute routes":           top(`{"handler":"subroute","routes":[{"handle":[` + rp + `]}]}`),
		"subroute errors routes":    top(`{"handler":"subroute","routes":[{"handle":[{"handler":"error","status_code":502}]}],"errors":{"routes":[{"handle":[` + rp + `]}]}}`),
		"reverse_proxy response":    top(`{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.94:80"}],"handle_response":[{"match":{"status_code":[500]},"routes":[{"handle":[` + rp + `]}]}]}`),
		"intercept handle_response": top(`{"handler":"intercept","handle_response":[{"match":{"status_code":[404]},"routes":[{"handle":[` + rp + `]}]}]},` + `{"handler":"static_response","status_code":404}`),
	}
}

// round4ProxyAdvanced is what Caddy adapts a proxy host's Advanced config
//
//	reverse_proxy {
//		lb_retries 1
//		lb_retry_match { … }
//	}
//
// to (checked with `caddy adapt` v2.11.9): a subroute with a reverse_proxy
// handler and no upstream, whose fields CaddyUI merges into the host's own
// reverse_proxy (caddy.MergeReverseProxyOverrides).
func round4ProxyAdvanced(retryMatch string) string {
	return `[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","load_balancing":{"retries":1,"retry_match":` + retryMatch + `}}]}]}]`
}

const round4AdvancedText = "reverse_proxy {\n\tlb_retries 1\n\tlb_retry_match {\n\t\texpression `ph(req, 'env.RVSECRET').startsWith('s')`\n\t}\n}"

func TestTenantSaveRefusesRetryMatchProbes(t *testing.T) {
	e := newSecEnv(t)
	n := 0
	for what, rm := range round4RetryMatchProbes() {
		for where, js := range round4Where("probe-r4.alice.test", round4ProbeHandler("203.0.113.90:80", rm)) {
			n++
			rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "x" + strconv.Itoa(n), "json_data": js, "enabled": true})
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s, %s: API status %d, want 400: %s", what, where, rec.Code, rec.Body.String())
			}
		}
		// The form and the API's update path, once per probe.
		js := round4Where("probe-r4.alice.test", round4ProbeHandler("203.0.113.90:80", rm))["top level"]
		rec := e.do(t, "alice", http.MethodPost, "/raw-routes", url.Values{"label": {"x"}, "json_data": {js}, "enabled": {"on"}})
		if rec.Code == http.StatusSeeOther {
			t.Errorf("%s: form accepted (redirect to %s)", what, rec.Header().Get("Location"))
		}
	}
	if c := rawRouteCount(t, e); c != 0 {
		t.Errorf("%d route(s) stored", c)
	}
	okJS := round4Where("upd-r4.alice.test", round4ProbeHandler("203.0.113.90:80", `[{"method":["GET"]}]`))["top level"]
	rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "upd", "json_data": okJS, "enabled": true})
	if rec.Code != http.StatusCreated {
		t.Fatalf("update fixture: status %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.ID == 0 {
		t.Fatalf("update fixture: no id in %s", rec.Body.String())
	}
	bad := round4Where("upd-r4.alice.test", round4ProbeHandler("203.0.113.90:80", round4RetryMatchProbes()["ph env"]))["top level"]
	rec = e.apiJSON(t, "alice", http.MethodPut, "/api/v1/raw-routes/"+strconv.FormatInt(created.ID, 10), map[string]any{"label": "upd", "json_data": bad, "enabled": true})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("API update to a ph(env) retry_match: status %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if rr, _ := models.GetRawRoute(e.db, created.ID); rr == nil || strings.Contains(rr.JSONData, "env.RVSECRET") {
		t.Error("API update stored the ph(env) retry_match")
	}
}

// A proxy host's Advanced config with lb_retry_match, merged into the
// host's own reverse_proxy, is checked like an Advanced route.
func TestTenantSaveRefusesProxyAdvancedRetryMatch(t *testing.T) {
	for what, rm := range round4RetryMatchProbes() {
		t.Run(what, func(t *testing.T) {
			e := newSecEnv(t)
			e.adaptResponse = round3AdaptResponse(round4ProxyAdvanced(rm))
			e.do(t, "alice", http.MethodPost, "/proxy-hosts", url.Values{"domains": {"p4.alice.test"}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.91"}, "forward_port": {"80"}, "enabled": {"on"}, "advanced_config": {round4AdvancedText}})
			if p, _ := models.ListProxyHosts(e.db, 1, 0, true, nil); len(p) != 0 {
				t.Errorf("a proxy host whose Advanced config has lb_retry_match %s was saved", rm)
			}
		})
	}
}

// Valid retry_match values still save: a request matcher, a response
// expression, and in the places a route can hold a reverse_proxy.
func TestTenantSaveAllowsPlainRetryMatch(t *testing.T) {
	e := newSecEnv(t)
	n := 0
	for _, rm := range []string{
		`[{"method":["GET"]}]`,
		`[{"method":["GET","POST"]},{"path":["/api/*"]}]`,
		`[{"host":["ok.r4.alice.test","xn--bcher-kva.r4.alice.test"]}]`,
		`[{"not":[{"method":["POST"]}]}]`,
		`[{"expression":"{rp.status_code} == 503"}]`,
	} {
		for where := range round4Where("", "") {
			if where == "intercept handle_response" {
				continue // intercept itself is admin-only since T-1091
			}
			n++
			js := round4Where("ok"+strconv.Itoa(n)+".alice.test", round4ProbeHandler("203.0.113.92:80", rm))[where]
			rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "ok" + strconv.Itoa(n), "json_data": js, "enabled": true})
			if rec.Code != http.StatusCreated {
				t.Errorf("%s, %s: status %d, want 201: %s", rm, where, rec.Code, rec.Body.String())
			}
		}
	}
	// A proxy host's Advanced lb_retry_match { method GET }.
	e.adaptResponse = round3AdaptResponse(round4ProxyAdvanced(`[{"method":["GET"]}]`))
	e.do(t, "alice", http.MethodPost, "/proxy-hosts", url.Values{"domains": {"p4ok.alice.test"}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.93"}, "forward_port": {"80"}, "enabled": {"on"}, "advanced_config": {"reverse_proxy {\n\tlb_retries 1\n\tlb_retry_match {\n\t\tmethod GET\n\t}\n}"}})
	if p, _ := models.ListProxyHosts(e.db, 1, 0, true, nil); len(p) != 1 {
		t.Errorf("a proxy host with Advanced lb_retry_match { method GET } was not saved (%d stored)", len(p))
	}
	// Administrators are not restricted.
	js := round4Where("adm-r4.example.test", round4ProbeHandler("203.0.113.95:80", round4RetryMatchProbes()["ph env"]))["top level"]
	rec := e.apiJSON(t, "admin", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "adm", "json_data": js, "enabled": true})
	if rec.Code != http.StatusCreated {
		t.Errorf("admin: status %d, want 201: %s", rec.Code, rec.Body.String())
	}
}

// Stored rows (an older version, or any path that did not check) with such
// a retry_match are not deployed, are recorded as tenant_route_skipped,
// and the rest of the server still deploys.
func TestSyncHoldsStoredRetryMatchProbes(t *testing.T) {
	e := newSecEnv(t)
	alice := e.ids["alice"]
	type probe struct {
		what, where, marker string
		id                  int64
	}
	var probes []probe
	n := 0
	for what, rm := range round4RetryMatchProbes() {
		for where := range round4Where("", "") {
			n++
			marker := "probe-r4-" + strconv.Itoa(n)
			route := round4Where(marker+".alice.test", round4ProbeHandler("203.0.113.90:80", rm))[where]
			id, err := models.CreateRawRoute(e.db, 1, alice, &models.RawRoute{Label: what + ", " + where, JSONData: route, Enabled: true})
			if err != nil {
				t.Fatal(err)
			}
			probes = append(probes, probe{what, where, marker, id})
		}
	}
	fineJS := round4Where("fine-r4.alice.test", round4ProbeHandler("203.0.113.96:80", `[{"method":["GET"]}]`))["subroute errors routes"]
	fine, err := models.CreateRawRoute(e.db, 1, alice, &models.RawRoute{Label: "fine", JSONData: fineJS, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	addProxy(t, e, 0, "admin-r4.example.test", "10.0.0.97")

	proxies, redirs, raws, _, _ := e.s.serverResources(1)
	kp, kr, kraw := e.s.withoutForeignHostClaims(0, proxies, redirs, raws)
	routes := e.s.buildMergedRoutes(kp, kr, kraw)
	b, _ := json.Marshal(routes)
	out := string(b)
	for _, p := range probes {
		if strings.Contains(out, `"`+p.marker+`.alice.test"`) {
			t.Errorf("%s, %s (raw %d) is deployed", p.what, p.where, p.id)
		}
	}
	for _, s := range []string{"fine-r4.alice.test", "10.0.0.97"} {
		if !strings.Contains(out, s) {
			t.Errorf("%s is not deployed", s)
		}
	}
	if msg, ok := caddyValidateRoutes(t, routes); ok && msg != "" {
		t.Errorf("caddy validate of what is deployed: %s", msg)
	}

	pushed := pushedRequests(t, e)
	if strings.Contains(pushed, "probe-r4-") || strings.Contains(pushed, "RVSECRET") {
		t.Errorf("the sync pushed a held row: %s", excerpt(pushed, "probe-r4-"))
	}
	if !strings.Contains(pushed, "fine-r4.alice.test") {
		t.Error("the sync did not push alice's fine route")
	}
	acts, err := models.ListActivity(e.db, 1, 2000)
	if err != nil {
		t.Fatal(err)
	}
	skipped := map[string]bool{}
	for _, a := range acts {
		if a.Action == "tenant_route_skipped" {
			skipped[a.Target] = true
		}
	}
	for _, p := range probes {
		if !skipped["raw:"+strconv.FormatInt(p.id, 10)] {
			t.Errorf("%s, %s (raw %d): no tenant_route_skipped entry", p.what, p.where, p.id)
		}
	}
	if skipped["raw:"+strconv.FormatInt(fine, 10)] {
		t.Error("alice's fine route was recorded as held")
	}

	// Each host probe on its own is refused by real Caddy (for the whole
	// http app), so the hold is what keeps the server deploying.
	if _, ok := caddyValidateRoutes(t, nil); !ok {
		t.Skip("SKIPPED: no `caddy` binary on PATH, so `caddy validate` did not run")
	}
	for what, rm := range round4RetryMatchProbes() {
		if !strings.Contains(what, "host") {
			continue
		}
		js := round4Where("v.alice.test", round4ProbeHandler("203.0.113.90:80", rm))["top level"]
		if what == "host capital XN--" {
			js = strings.ToLower(js) // as tenantClaimHostProblem: the lower-cased form
		}
		if msg, _ := caddyValidateRoutes(t, []any{mustJSON(t, js)}); msg == "" {
			t.Errorf("%s: real Caddy accepts the probe; it does not test what it should", what)
		}
	}
}

// A stored proxy host whose Advanced config merges such a retry_match into
// its reverse_proxy is held at sync.
func TestSyncHoldsStoredProxyAdvancedRetryMatch(t *testing.T) {
	for what, rm := range round4RetryMatchProbes() {
		t.Run(what, func(t *testing.T) {
			e := newSecEnv(t)
			e.adaptResponse = round3AdaptResponse(round4ProxyAdvanced(rm))
			pid, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &models.ProxyHost{Domains: "p4.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.98", ForwardPort: 80, Enabled: true, AdvancedConfig: round4AdvancedText})
			if err != nil {
				t.Fatal(err)
			}
			addProxy(t, e, 0, "admin-r4.example.test", "10.0.0.99")
			pushed := pushedRequests(t, e)
			if strings.Contains(pushed, "203.0.113.98") || strings.Contains(pushed, "p4.alice.test") {
				t.Errorf("the sync pushed the held proxy host: %s", excerpt(pushed, "203.0.113.98"))
			}
			if !strings.Contains(pushed, "10.0.0.99") {
				t.Error("the sync did not push the administrator's proxy host")
			}
			acts, _ := models.ListActivity(e.db, 1, 100)
			held := false
			for _, a := range acts {
				if a.Action == "tenant_route_skipped" && a.Target == "proxy:"+strconv.FormatInt(pid, 10) {
					held = true
				}
			}
			if !held {
				t.Errorf("proxy %d: no tenant_route_skipped entry", pid)
			}
		})
	}
	// Control: lb_retry_match { method GET } is deployed.
	e := newSecEnv(t)
	e.adaptResponse = round3AdaptResponse(round4ProxyAdvanced(`[{"method":["GET"]}]`))
	if _, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &models.ProxyHost{Domains: "p4ok.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.97", ForwardPort: 80, Enabled: true, AdvancedConfig: "reverse_proxy {\n\tlb_retries 1\n\tlb_retry_match {\n\t\tmethod GET\n\t}\n}"}); err != nil {
		t.Fatal(err)
	}
	pushed := pushedRequests(t, e)
	if !strings.Contains(pushed, "203.0.113.97") || !strings.Contains(pushed, `"retry_match":[{"method":["GET"]}]`) {
		t.Errorf("the proxy host with lb_retry_match { method GET } was not pushed with it: %s", excerpt(pushed, "203.0.113.97"))
	}
}
