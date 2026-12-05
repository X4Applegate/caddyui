// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// rlRoute is a non-admin route on alice's host with one rate_limit handler
// (JSON of the handler's own fields, after "handler").
func rlRoute(handlerFields string) string {
	return `{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"rate_limit",` + handlerFields + `},{"handler":"static_response","body":"rl"}]}`
}

// rlZone is a rate_limit handler with one zone (JSON of its fields).
func rlZone(zoneFields string) string {
	return `"rate_limits":{"my-zone":{` + zoneFields + `}}`
}

const rlOKZone = `"key":"{http.vars.client_ip}","window":"1m","max_events":10`

// T-1088 items 2 and 3: what a non-admin's rate_limit handler may hold.
func TestTenantRateLimitRefusals(t *testing.T) {
	e := newSecEnv(t)
	for name, c := range map[string]struct{ route, want string }{
		// Item 3: storage and distributed write files where the account says.
		"storage":              {rlRoute(`"storage":{"module":"file_system","root":"/data/caddy"},` + rlZone(rlOKZone)), `"storage"`},
		"storage empty object": {rlRoute(`"storage":{},` + rlZone(rlOKZone)), `"storage"`},
		"distributed":          {rlRoute(`"distributed":{"write_interval":"5s","read_interval":"5s"},` + rlZone(rlOKZone)), `"distributed"`},
		"distributed empty":    {rlRoute(`"distributed":{},` + rlZone(rlOKZone)), `"distributed"`},
		// Item 2: max_events 0 panics every request once a bucket exists;
		// Caddy refuses a negative or fractional one; a huge one is
		// allocated per key.
		"max_events 0":          {rlRoute(rlZone(`"key":"","window":"1m","max_events":0`)), `"max_events"`},
		"max_events absent":     {rlRoute(rlZone(`"key":"k","window":"1m"`)), `"max_events"`},
		"max_events -1":         {rlRoute(rlZone(`"key":"k","window":"1m","max_events":-1`)), `"max_events"`},
		"max_events 1.5":        {rlRoute(rlZone(`"key":"k","window":"1m","max_events":1.5`)), `"max_events"`},
		"max_events string":     {rlRoute(rlZone(`"key":"k","window":"1m","max_events":"10"`)), `"max_events"`},
		"max_events 1000001":    {rlRoute(rlZone(`"key":"k","window":"1m","max_events":1000001`)), `"max_events"`},
		"max_events 1e9":        {rlRoute(rlZone(`"key":"k","window":"1m","max_events":1000000000`)), `"max_events"`},
		"window absent":         {rlRoute(rlZone(`"key":"k","max_events":10`)), `"window"`},
		"window 0s":             {rlRoute(rlZone(`"key":"k","window":"0s","max_events":10`)), `"window"`},
		"window -1m":            {rlRoute(rlZone(`"key":"k","window":"-1m","max_events":10`)), `"window"`},
		"window 0":              {rlRoute(rlZone(`"key":"k","window":0,"max_events":10`)), `"window"`},
		"window -5":             {rlRoute(rlZone(`"key":"k","window":-5,"max_events":10`)), `"window"`},
		"window 1.5":            {rlRoute(rlZone(`"key":"k","window":1.5,"max_events":10`)), `"window"`},
		"window unreadable":     {rlRoute(rlZone(`"key":"k","window":"soon","max_events":10`)), `"window"`},
		"window -1d":            {rlRoute(rlZone(`"key":"k","window":"-1d","max_events":10`)), `"window"`},
		"sweep_interval -1":     {rlRoute(`"sweep_interval":-1,` + rlZone(rlOKZone)), `"sweep_interval"`},
		"sweep_interval 1ns":    {rlRoute(`"sweep_interval":"1ns",` + rlZone(rlOKZone)), `"sweep_interval"`},
		"jitter -1":             {rlRoute(`"jitter":-1,` + rlZone(rlOKZone)), `"jitter"`},
		"jitter string":         {rlRoute(`"jitter":"0.5",` + rlZone(rlOKZone)), `"jitter"`},
		"key number":            {rlRoute(rlZone(`"key":5,"window":"1m","max_events":10`)), "cannot read"},
		"rate_limits list":      {rlRoute(`"rate_limits":[{"key":"k"}]`), "cannot read"},
		"zone not an object":    {rlRoute(`"rate_limits":{"z":"x"}`), "cannot read"},
		"in a subroute's route": {`{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"rate_limit",` + rlZone(`"key":"","window":"1m","max_events":0`) + `}]}]}]}`, `"max_events"`},
		"in an errors route":    {`{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"subroute","errors":{"routes":[{"handle":[{"handler":"rate_limit","storage":{"module":"file_system","root":"/tmp"},` + rlZone(rlOKZone) + `}]}]}}]}`, `"storage"`},
	} {
		why := e.s.tenantRouteViolation(mustJSON(t, c.route))
		if why == "" || !strings.Contains(why, c.want) {
			t.Errorf("%s: tenantRouteViolation = %q, want a refusal naming %s", name, why, c.want)
		}
	}
	// Through the save paths (API and form) a refused one is not stored.
	for _, js := range []string{
		rlRoute(rlZone(`"key":"","window":"1m","max_events":0`)),
		rlRoute(`"storage":{"module":"file_system","root":"/data/caddy"},` + rlZone(rlOKZone)),
	} {
		rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "rl", "json_data": js, "enabled": true})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("API save of %s: status %d, want 400: %s", js, rec.Code, rec.Body.String())
		}
	}
	if n := rawRouteCount(t, e); n != 0 {
		t.Errorf("%d refused route(s) stored", n)
	}

	// Controls: an account's own zone names and normal matchers, the
	// settings a non-admin may use, and the form's largest values.
	for name, js := range map[string]string{
		"own zone, matchers":   rlRoute(`"rate_limits":{"api":{"key":"{http.vars.client_ip}","window":"1m","max_events":10,"match":[{"path":["/api/*"]},{"method":["POST"],"not":[{"header":{"X-Internal":["1"]}}]}]},"login":{"key":"{http.request.remote.host}","window":"10m","max_events":5,"match":[{"path":["/login"]}]}}`),
		"window 1d":            rlRoute(rlZone(`"key":"k","window":"1d","max_events":1000000`)),
		"window in ns":         rlRoute(rlZone(`"key":"k","window":60000000000,"max_events":1`)),
		"jitter, log_key":      rlRoute(`"jitter":0.2,"log_key":true,` + rlZone(rlOKZone)),
		"static key, no match": rlRoute(rlZone(`"key":"static","window":"30s","max_events":100`)),
		"no zones":             rlRoute(`"rate_limits":{}`),
		"zone named like ours": rlRoute(`"rate_limits":{"caddyui_rl_1":{"key":"{http.vars.client_ip}","window":"1m","max_events":10}}`),
	} {
		if why := e.s.tenantRouteViolation(mustJSON(t, js)); why != "" {
			t.Errorf("control %s: refused: %s", name, why)
		}
	}
	rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "ok", "json_data": rlRoute(rlZone(rlOKZone)), "enabled": true})
	if rec.Code != http.StatusCreated {
		t.Errorf("control: API save of a plain zone: status %d, want 201: %s", rec.Code, rec.Body.String())
	}
	// An administrator's handler is not judged.
	adm := mustJSON(t, rlRoute(`"storage":{"module":"file_system","root":"/data/caddy"},"sweep_interval":"10s",`+rlZone(`"key":"","window":"1m","max_events":0`)))
	if _, ok, _, judged := e.s.sanitizeTenantRouteState(e.s.newTenantGuard(false), sql.NullInt64{}, "x", adm); !ok || judged {
		t.Error("an administrator's rate_limit handler was judged")
	}
	rec = e.apiJSON(t, "admin", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "adm", "json_data": rlRoute(`"storage":{"module":"file_system","root":"/data/caddy"},` + rlZone(rlOKZone)), "enabled": true})
	if rec.Code != http.StatusCreated {
		t.Errorf("admin: status %d, want 201 (administrators are not restricted): %s", rec.Code, rec.Body.String())
	}
}

// zoneNames returns the zone names of every rate_limit handler in v.
func zoneNames(v any) []string {
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if t["handler"] == "rate_limit" {
				if z, ok := t["rate_limits"].(map[string]any); ok {
					out = append(out, sortedKeys(z)...)
				}
			}
			for _, k := range sortedKeys(t) {
				walk(t[k])
			}
		case []any:
			for _, x := range t {
				walk(x)
			}
		}
	}
	walk(v)
	return out
}

// T-1088 item 2: a non-admin's zones are deployed in the owner's own
// namespace, whatever they are called, so no other account's zone and no
// per-host zone (caddyui_rl_<id>) can be named. An administrator's names
// are left alone.
func TestTenantRateLimitZonesNamespaced(t *testing.T) {
	e := newSecEnv(t)
	alice := sql.NullInt64{Int64: e.ids["alice"], Valid: true}
	bob := sql.NullInt64{Int64: e.ids["bob"], Valid: true}
	g := e.s.newTenantGuard(false)

	// The zone of an administrator's rate-limited proxy host, and an
	// account's route naming it, at the top and in a subroute.
	victim := models.ProxyHost{ID: 7, Domains: "victim.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.7", ForwardPort: 80, Enabled: true,
		RateLimitEnabled: true, RateLimitEvents: 100, RateLimitWindowSec: 60}
	admOut, ok, _, judged := e.s.sanitizeTenantRouteState(g, sql.NullInt64{}, "victim", caddy.BuildProxyRoute(victim, nil))
	if !ok || judged {
		t.Fatalf("the administrator's host: ok=%v judged=%v", ok, judged)
	}
	if got := zoneNames(mustRoundTrip(t, admOut)); len(got) != 1 || got[0] != "caddyui_rl_7" {
		t.Fatalf("administrator's per-host zone = %v, want [caddyui_rl_7] unchanged", got)
	}
	attack := `{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{"caddyui_rl_7":{"key":"{http.vars.client_ip}","window":"1m","max_events":1},"shared":{"key":"k","window":"1m","max_events":5}}},` +
		`{"handler":"subroute","routes":[{"handle":[{"handler":"rate_limit","rate_limits":{"caddyui_rl_7":{"key":"k","window":"1m","max_events":1}}}]}]}]}`
	pa := tenantRateLimitZonePrefix(alice.Int64)
	pb := tenantRateLimitZonePrefix(bob.Int64)
	for _, c := range []struct {
		owner  sql.NullInt64
		prefix string
	}{{alice, pa}, {bob, pb}} {
		out, ok, state, _ := e.s.sanitizeTenantRouteState(g, c.owner, "x", mustJSON(t, attack))
		if !ok {
			t.Fatalf("owner %d: route not deployed", c.owner.Int64)
		}
		if state != "" {
			t.Errorf("owner %d: state %q, want \"\" (namespacing is not a setting left out)", c.owner.Int64, state)
		}
		got := zoneNames(out)
		want := []string{c.prefix + "caddyui_rl_7", c.prefix + "shared", c.prefix + "caddyui_rl_7"}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("owner %d: deployed zones %v, want %v", c.owner.Int64, got, want)
		}
	}
	if pa == pb || !strings.HasPrefix(pa, "caddyui_t") || strings.HasPrefix(pa, "caddyui_rl_") {
		t.Errorf("prefixes %q and %q: want distinct, outside caddyui_rl_", pa, pb)
	}
	// The prefix reads back to one owner: owner 5's "5_x" is not owner 55's "x".
	if tenantRateLimitZonePrefix(5)+"5_x" == tenantRateLimitZonePrefix(55)+"x" {
		t.Error("two owners' zone names collide")
	}

	// A non-admin's own rate-limited proxy host (the form's zone) passes
	// the checks and is deployed in its namespace.
	own := victim
	own.ID, own.Domains = 8, "own.alice.test"
	out, ok, _, _ := e.s.sanitizeTenantRouteState(g, alice, "own", caddy.BuildProxyRoute(own, nil))
	if !ok {
		t.Fatal("alice's rate-limited proxy host is not deployed")
	}
	if got := zoneNames(out); len(got) != 1 || got[0] != pa+"caddyui_rl_8" {
		t.Errorf("alice's per-host zone = %v, want [%scaddyui_rl_8]", got, pa)
	}
	if b, _ := json.Marshal(out); !strings.Contains(string(b), `"key":"{http.vars.client_ip}"`) {
		t.Errorf("alice's per-host zone lost its key: %s", b)
	}

	// Through a real sync: stored rows (any path, any version) are
	// namespaced too, and real Caddy accepts what is deployed.
	adminHost, err := models.CreateProxyHost(e.db, 1, 0, &models.ProxyHost{Domains: "adm.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.70", ForwardPort: 80, Enabled: true,
		RateLimitEnabled: true, RateLimitEvents: 100, RateLimitWindowSec: 60})
	if err != nil {
		t.Fatal(err)
	}
	victimZone := fmt.Sprintf("caddyui_rl_%d", adminHost)
	if _, err := models.CreateRawRoute(e.db, 1, alice.Int64, &models.RawRoute{Label: "named", Enabled: true,
		JSONData: `{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{"` + victimZone + `":{"key":"{http.vars.client_ip}","window":"1m","max_events":1}}},{"handler":"static_response","body":"probe-named"}]}`}); err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateRawRoute(e.db, 1, alice.Int64, &models.RawRoute{Label: "zero", Enabled: true,
		JSONData: `{"match":[{"host":["rl0.alice.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{"` + victimZone + `":{"key":"","window":"1m","max_events":0}}},{"handler":"static_response","body":"probe-zero"}]}`}); err != nil {
		t.Fatal(err)
	}
	proxies, redirs, raws, _, _ := e.s.serverResources(1)
	kp, kr, kraw := e.s.withoutForeignHostClaims(0, proxies, redirs, raws)
	routes := e.s.buildMergedRoutes(kp, kr, kraw)
	if got := zoneNames(mustRoundTrip(t, routes)); fmt.Sprint(got) != fmt.Sprint([]string{victimZone, pa + victimZone}) &&
		fmt.Sprint(got) != fmt.Sprint([]string{pa + victimZone, victimZone}) {
		t.Errorf("deployed zones %v, want the administrator's %s and alice's %s%s", got, victimZone, pa, victimZone)
	}
	b, _ := json.Marshal(routes)
	if strings.Contains(string(b), "probe-zero") {
		t.Error("alice's stored route with max_events 0 is deployed")
	}
	if !strings.Contains(string(b), "probe-named") {
		t.Error("alice's stored route with a valid zone is not deployed")
	}
	if msg, ok := caddyValidateRoutes(t, routes); ok && msg != "" {
		t.Errorf("caddy validate of what is deployed: %s", msg)
	}
	pushed := pushedRequests(t, e)
	if !strings.Contains(pushed, `"`+pa+victimZone+`"`) || strings.Contains(pushed, "probe-zero") {
		t.Errorf("the sync did not push alice's zone namespaced, or pushed the max_events 0 one: %s", excerpt(pushed, victimZone))
	}
}

func mustRoundTrip(t *testing.T, v any) any {
	t.Helper()
	out, err := jsonRoundTrip(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// T-1088 item 4: the value of every field of requestMatcherSetFields must
// have the shape Caddy decodes: a list whose elements are objects (or null,
// an empty set); the whole value may be null except for "not", a matcher
// module's value. Before, asAnySlice read any other value as an empty list,
// so the checks passed what Caddy then refused.
func TestTenantMatcherSetsMustBeLists(t *testing.T) {
	e := newSecEnv(t)
	for _, f := range requestMatcherSetFields {
		place := matcherSetSamples[f.in]
		name := f.in + "." + f.key
		for _, bad := range []string{
			`{"path":["/x"]}`,
			`{"expression":"ph(req, 'env.SECRET') == 'a'"}`,
			`{"file":{"try_files":["/etc/passwd"]}}`,
			`"path"`,
			`["x"]`,
			`[{"method":["GET"]},"x"]`,
			`[[{"method":["GET"]}]]`,
			`5`,
			`true`,
		} {
			route := mustJSON(t, place(bad))
			if why := tenantJSONKeyProblem(route); why == "" || !strings.Contains(why, f.key) {
				t.Errorf("%s = %s: JSON key check = %q, want a refusal naming %q", name, bad, why, f.key)
			}
			if why := e.s.tenantRouteViolation(route); why == "" {
				t.Errorf("%s = %s: tenantRouteViolation passes it", name, bad)
			}
		}
		// What Caddy accepts.
		for _, good := range []string{`[]`, `[null]`, `[{}]`, `[{"method":["GET"]},null,{"path":["/a"]}]`} {
			route := mustJSON(t, place(good))
			if why := tenantJSONKeyProblem(route); why != "" {
				t.Errorf("%s = %s: JSON key check refuses it: %s", name, good, why)
			}
			if why := e.s.tenantRouteViolation(route); why != "" {
				t.Errorf("%s = %s: tenantRouteViolation refuses it: %s", name, good, why)
			}
		}
		// null: a struct field may be null, a "not" matcher may not
		// ("module value cannot be null").
		why := tenantJSONKeyProblem(mustJSON(t, place(`null`)))
		if f.in == inMatcherSet && why == "" {
			t.Errorf("%s = null: passes, and Caddy refuses it", name)
		}
		if f.in != inMatcherSet && why != "" {
			t.Errorf("%s = null: refused (%s), and Caddy accepts it", name, why)
		}
	}
	// "not" written as a single matcher set object, at depth.
	notObj := `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"match":[{"not":{"path":["/x"]}}],"handle":[{"handler":"static_response","body":"x"}]}]}]}`
	if why := e.s.tenantRouteViolation(mustJSON(t, notObj)); !strings.Contains(why, `"not"`) {
		t.Errorf("a \"not\" object in a subroute: tenantRouteViolation = %q", why)
	}
	// Through the API.
	js := `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.120:80"}],"load_balancing":{"retries":1,"retry_match":{"expression":"ph(req, 'env.SECRET') == 'a'"}}}]}`
	rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "x", "json_data": js, "enabled": true})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("API save of a retry_match object: status %d, want 400: %s", rec.Code, rec.Body.String())
	}
	// Controls: response matchers are objects under "match" and pass.
	for _, js := range []string{
		`{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"encode","encodings":{"gzip":{}},"match":{"headers":{"Content-Type":["text/*"]}}}]}`,
		`{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.120:80"}],"handle_response":[{"match":{"status_code":[500]},"routes":[{"handle":[{"handler":"static_response","body":"x"}]}]}]}]}`,
		`{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"headers","response":{"set":{"X-A":["1"]},"require":{"status_code":[200]}}}]}`,
	} {
		if why := e.s.tenantRouteViolation(mustJSON(t, js)); why != "" {
			t.Errorf("control %s: refused: %s", js, why)
		}
	}
	// An administrator is not restricted.
	rec = e.apiJSON(t, "admin", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "adm", "json_data": `{"match":[{"host":["adm.example.test"]}],"handle":[{"handler":"static_response","body":"x"}]}`, "enabled": true})
	if rec.Code != http.StatusCreated {
		t.Errorf("admin control: status %d: %s", rec.Code, rec.Body.String())
	}
}

// T-1088 item 5 (defence in depth): an "expression" anywhere in a
// non-admin's route gets the CEL check, also outside the fields of
// requestMatcherSetFields (a field a plugin or a later Caddy adds).
func TestTenantExpressionCheckedAtAnyDepth(t *testing.T) {
	e := newSecEnv(t)
	for name, js := range map[string]string{
		"unknown handler, string": `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"some_plugin","when":{"expression":"ph(req, 'env.SECRET') == 'a'"}}]}`,
		"unknown handler, expr":   `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"some_plugin","when":[{"expression":{"expr":"file('/etc/passwd')"}}]}]}`,
		"deep in a subroute":      `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"some_plugin","a":{"b":{"expression":"ph(req, 'file./etc/hostname') == 'x'"}}}]}]}]}`,
	} {
		if why := e.s.tenantRouteViolation(mustJSON(t, js)); why == "" || !strings.Contains(why, "admin-only") {
			t.Errorf("%s: tenantRouteViolation = %q, want the CEL refusal", name, why)
		}
	}
	// Controls: an allowed expression at depth, and "expression" as data
	// (a header or query parameter of that name, whose value is a list).
	for name, js := range map[string]string{
		"allowed expression": `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"match":[{"expression":"{http.request.uri.path} == '/x'"}],"handle":[{"handler":"static_response","body":"x"}]}]}]}`,
		"header named so":    `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"headers","request":{"set":{"expression":["v"]}}},{"handler":"static_response","body":"x"}]}`,
		"query named so":     `{"match":[{"host":["s.alice.test"],"query":{"expression":["v"]}}],"handle":[{"handler":"static_response","body":"x"}]}`,
	} {
		if why := e.s.tenantRouteViolation(mustJSON(t, js)); why != "" {
			t.Errorf("control %s: refused: %s", name, why)
		}
	}
}
