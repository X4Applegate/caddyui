// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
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
		"max_events 0":      {rlRoute(rlZone(`"key":"","window":"1m","max_events":0`)), `"max_events"`},
		"max_events absent": {rlRoute(rlZone(`"key":"k","window":"1m"`)), `"max_events"`},
		"max_events -1":     {rlRoute(rlZone(`"key":"k","window":"1m","max_events":-1`)), `"max_events"`},
		"max_events 1.5":    {rlRoute(rlZone(`"key":"k","window":"1m","max_events":1.5`)), `"max_events"`},
		"max_events string": {rlRoute(rlZone(`"key":"k","window":"1m","max_events":"10"`)), `"max_events"`},
		"max_events 10001":  {rlRoute(rlZone(`"key":"k","window":"1m","max_events":10001`)), `"max_events"`},
		"max_events 1e6":    {rlRoute(rlZone(`"key":"k","window":"1m","max_events":1000000`)), `"max_events"`},
		"max_events 1e9":    {rlRoute(rlZone(`"key":"k","window":"1m","max_events":1000000000`)), `"max_events"`},
		// Round 2: a bucket lives for its window.
		"window 25h":         {rlRoute(rlZone(`"key":"k","window":"25h","max_events":10`)), `"window"`},
		"window 2d":          {rlRoute(rlZone(`"key":"k","window":"2d","max_events":10`)), `"window"`},
		"window 24h + 1ns":   {rlRoute(rlZone(`"key":"k","window":"24h0m0.000000001s","max_events":10`)), `"window"`},
		"window ns over 24h": {rlRoute(rlZone(`"key":"k","window":86400000000001,"max_events":10`)), `"window"`},
		// Round 2: the key, the reviewer's repro first.
		"reviewer's repro":     {rlRoute(rlZone(`"key":"{http.request.body}","window":"100000d","max_events":1`)), `"key"`},
		"key body":             {rlRoute(rlZone(`"key":"{http.request.body}","window":"1m","max_events":1`)), `"key"`},
		"key body_base64":      {rlRoute(rlZone(`"key":"{http.request.body_base64}","window":"1m","max_events":1`)), `"key"`},
		"key uri":              {rlRoute(rlZone(`"key":"{http.request.uri}","window":"1m","max_events":1`)), `"key"`},
		"key query arg":        {rlRoute(rlZone(`"key":"{http.request.uri.query.q}","window":"1m","max_events":1`)), `"key"`},
		"key header":           {rlRoute(rlZone(`"key":"{http.request.header.X-Id}","window":"1m","max_events":1`)), `"key"`},
		"key cookie":           {rlRoute(rlZone(`"key":"{http.request.cookie.sid}","window":"1m","max_events":1`)), `"key"`},
		"key other var":        {rlRoute(rlZone(`"key":"{http.vars.mine}","window":"1m","max_events":1`)), `"key"`},
		"key ip plus header":   {rlRoute(rlZone(`"key":"{http.vars.client_ip}-{http.request.header.X}","window":"1m","max_events":1`)), `"key"`},
		"key shorthand ip":     {rlRoute(rlZone(`"key":"{client_ip}","window":"1m","max_events":1`)), `"key"`},
		"key shorthand remote": {rlRoute(rlZone(`"key":"{remote_host}","window":"1m","max_events":1`)), `"key"`},
		"key shorthand host":   {rlRoute(rlZone(`"key":"{host}","window":"1m","max_events":1`)), `"key"`},
		"key other case":       {rlRoute(rlZone(`"key":"{http.vars.client_IP}","window":"1m","max_events":1`)), `"key"`},
		"key spaced":           {rlRoute(rlZone(`"key":"{ http.vars.client_ip}","window":"1m","max_events":1`)), `"key"`},
		"key nested":           {rlRoute(rlZone(`"key":"{http.request.uri{http.request.host}}","window":"1m","max_events":1`)), `"key"`},
		"key split by allowed": {rlRoute(rlZone(`"key":"{http.request.bo{http.request.host}dy}","window":"1m","max_events":1`)), `"key"`},
		"key escaped braces":   {rlRoute(rlZone(`"key":"\\{http.request.body\\}","window":"1m","max_events":1`)), `"key"`},
		"key lone brace":       {rlRoute(rlZone(`"key":"{http.vars.client_ip}}","window":"1m","max_events":1`)), `"key"`},
		// Round 3: the Host keeps the client's spelling (any case).
		"key host":       {rlRoute(rlZone(`"key":"{http.request.host}","window":"1m","max_events":10`)), `"key"`},
		"key host mixed": {rlRoute(rlZone(`"key":"api:{http.request.host}/{http.vars.client_ip}","window":"1m","max_events":10`)), `"key"`},
		// Round 3: zones per route, and what they allow together.
		"9 zones":            {rlRoute(`"rate_limits":{"z1":{"window":"1m","max_events":1},"z2":{"window":"1m","max_events":1},"z3":{"window":"1m","max_events":1},"z4":{"window":"1m","max_events":1},"z5":{"window":"1m","max_events":1},"z6":{"window":"1m","max_events":1},"z7":{"window":"1m","max_events":1},"z8":{"window":"1m","max_events":1},"z9":{"window":"1m","max_events":1}}`), "at most 8 rate_limit zones"},
		"9 zones over 2":     {`{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{"z1":{"window":"1m","max_events":1},"z2":{"window":"1m","max_events":1},"z3":{"window":"1m","max_events":1},"z4":{"window":"1m","max_events":1},"z5":{"window":"1m","max_events":1}}},{"handler":"subroute","routes":[{"handle":[{"handler":"rate_limit","rate_limits":{"z6":{"window":"1m","max_events":1},"z7":{"window":"1m","max_events":1},"z8":{"window":"1m","max_events":1},"z9":{"window":"1m","max_events":1}}}]}]}]}`, "at most 8 rate_limit zones"},
		"sum over 10000":     {rlRoute(`"rate_limits":{"a":{"window":"1m","max_events":6000},"b":{"window":"1m","max_events":4001}}`), "at most 10,000 requests per window"},
		"sum over 2 handler": {`{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{"a":{"window":"1m","max_events":10000}}},{"handler":"rate_limit","rate_limits":{"b":{"window":"1m","max_events":1}}}]}`, "at most 10,000 requests per window"},
		// An escaped allowed placeholder is literal text to Caddy (one
		// bucket for every client): refused as written.
		"key escaped allowed": {rlRoute(rlZone(`"key":"\\{http.vars.client_ip}","window":"1m","max_events":1`)), `"key"`},
		// Round 2: the variable a zone may be keyed on.
		"vars client_ip":             {`{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"vars","client_ip":"{http.request.body}"},{"handler":"rate_limit",` + rlZone(rlOKZone) + `},{"handler":"static_response","body":"rl"}]}`, "client_ip"},
		"vars client_ip literal":     {`{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"vars","client_ip":"192.0.2.1"},{"handler":"static_response","body":"rl"}]}`, "client_ip"},
		"vars name with placeholder": {`{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"vars","{http.request.header.X-Name}":"{http.request.body}"},{"handler":"static_response","body":"rl"}]}`, "placeholder"},
		"vars in a subroute":         {`{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"vars","client_ip":"x"}]}]}]}`, "client_ip"},
		"window absent":              {rlRoute(rlZone(`"key":"k","max_events":10`)), `"window"`},
		"window 0s":                  {rlRoute(rlZone(`"key":"k","window":"0s","max_events":10`)), `"window"`},
		"window -1m":                 {rlRoute(rlZone(`"key":"k","window":"-1m","max_events":10`)), `"window"`},
		"window 0":                   {rlRoute(rlZone(`"key":"k","window":0,"max_events":10`)), `"window"`},
		"window -5":                  {rlRoute(rlZone(`"key":"k","window":-5,"max_events":10`)), `"window"`},
		"window 1.5":                 {rlRoute(rlZone(`"key":"k","window":1.5,"max_events":10`)), `"window"`},
		"window unreadable":          {rlRoute(rlZone(`"key":"k","window":"soon","max_events":10`)), `"window"`},
		"window -1d":                 {rlRoute(rlZone(`"key":"k","window":"-1d","max_events":10`)), `"window"`},
		"sweep_interval -1":          {rlRoute(`"sweep_interval":-1,` + rlZone(rlOKZone)), `"sweep_interval"`},
		"sweep_interval 1ns":         {rlRoute(`"sweep_interval":"1ns",` + rlZone(rlOKZone)), `"sweep_interval"`},
		"jitter -1":                  {rlRoute(`"jitter":-1,` + rlZone(rlOKZone)), `"jitter"`},
		"jitter string":              {rlRoute(`"jitter":"0.5",` + rlZone(rlOKZone)), `"jitter"`},
		"key number":                 {rlRoute(rlZone(`"key":5,"window":"1m","max_events":10`)), "cannot read"},
		"rate_limits list":           {rlRoute(`"rate_limits":[{"key":"k"}]`), "cannot read"},
		"zone not an object":         {rlRoute(`"rate_limits":{"z":"x"}`), "cannot read"},
		"in a subroute's route":      {`{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"rate_limit",` + rlZone(`"key":"","window":"1m","max_events":0`) + `}]}]}]}`, `"max_events"`},
		"in an errors route":         {`{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"subroute","errors":{"routes":[{"handle":[{"handler":"rate_limit","storage":{"module":"file_system","root":"/tmp"},` + rlZone(rlOKZone) + `}]}]}}]}`, `"storage"`},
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
		"own zone, matchers": rlRoute(`"rate_limits":{"api":{"key":"{http.vars.client_ip}","window":"1m","max_events":10,"match":[{"path":["/api/*"]},{"method":["POST"],"not":[{"header":{"X-Internal":["1"]}}]}]},"login":{"key":"{http.request.remote.host}","window":"10m","max_events":5,"match":[{"path":["/login"]}]}}`),
		"window 1d, 10000":   rlRoute(rlZone(`"key":"k","window":"1d","max_events":10000`)),
		"window 24h in ns":   rlRoute(rlZone(`"key":"k","window":86400000000000,"max_events":1`)),
		"key remote.host":    rlRoute(rlZone(`"key":"{http.request.remote.host}","window":"1m","max_events":10`)),
		"key mixed":          rlRoute(rlZone(`"key":"api:{http.request.remote.host}/{http.vars.client_ip}","window":"1m","max_events":10`)),
		// Round 3 controls: 8 zones within 10,000; one name in two
		// handlers counts once, at its largest max_events.
		"8 zones":              rlRoute(`"rate_limits":{"z1":{"window":"1m","max_events":1250},"z2":{"window":"1m","max_events":1250},"z3":{"window":"1m","max_events":1250},"z4":{"window":"1m","max_events":1250},"z5":{"window":"1m","max_events":1250},"z6":{"window":"1m","max_events":1250},"z7":{"window":"1m","max_events":1250},"z8":{"window":"1m","max_events":1250}}`),
		"one name twice":       `{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{"a":{"window":"1m","max_events":10000}}},{"handler":"subroute","routes":[{"handle":[{"handler":"rate_limit","rate_limits":{"a":{"window":"1m","max_events":6000}}}]}]}]}`,
		"key empty":            rlRoute(rlZone(`"key":"","window":"1m","max_events":10`)),
		"key absent":           rlRoute(rlZone(`"window":"1m","max_events":10`)),
		"vars other names":     `{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"vars","tier":"gold","Client_Ip_Note":"x"},{"handler":"rate_limit",` + rlZone(rlOKZone) + `}]}`,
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

// zoneMaxEvents returns the max_events of every zone of every rate_limit
// handler in v, by zone name.
func zoneMaxEvents(t *testing.T, v any) map[string]float64 {
	t.Helper()
	out := map[string]float64{}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if x["handler"] == "rate_limit" {
				if zs, ok := x["rate_limits"].(map[string]any); ok {
					for name, z := range zs {
						if zm, ok := z.(map[string]any); ok {
							out[name], _ = zm["max_events"].(float64)
						}
					}
				}
			}
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(mustRoundTrip(t, v))
	return out
}

// T-1088 round 2: stored non-admin rows that break the new zone rules (an
// older version, or a path that did not check) are not deployed, and each
// is recorded as tenant_route_skipped; a row within them is deployed.
func TestTenantRateLimitStoredRowsHeld(t *testing.T) {
	e := newSecEnv(t)
	alice := e.ids["alice"]
	zone := func(marker, z string) string {
		return `{"match":[{"host":["` + marker + `.alice.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{"z":{` + z + `}}},{"handler":"static_response","body":"probe-` + marker + `"}]}`
	}
	held := map[string]string{
		"repro":  zone("repro", `"key":"{http.request.body}","window":"100000d","max_events":1`),
		"key":    zone("key", `"key":"{http.request.header.X-Id}","window":"1m","max_events":10`),
		"host":   zone("host", `"key":"{http.request.host}","window":"1m","max_events":10`),
		"sum":    `{"match":[{"host":["sum.alice.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{"a":{"window":"1m","max_events":10000},"b":{"window":"1m","max_events":10000}}},{"handler":"static_response","body":"probe-sum"}]}`,
		"uri":    zone("uri", `"key":"{http.request.uri}","window":"1m","max_events":1000000`),
		"events": zone("events", `"key":"{http.vars.client_ip}","window":"1m","max_events":10001`),
		"window": zone("window", `"key":"{http.vars.client_ip}","window":"25h","max_events":10`),
		"vars":   `{"match":[{"host":["vars.alice.test"]}],"handle":[{"handler":"vars","client_ip":"{http.request.body}"},{"handler":"rate_limit","rate_limits":{"z":{"key":"{http.vars.client_ip}","window":"1m","max_events":1}}},{"handler":"static_response","body":"probe-vars"}]}`,
	}
	ids := map[string]int64{}
	for what, js := range held {
		id, err := models.CreateRawRoute(e.db, 1, alice, &models.RawRoute{Label: what, JSONData: js, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ids[what] = id
	}
	fine, err := models.CreateRawRoute(e.db, 1, alice, &models.RawRoute{Label: "fine", Enabled: true,
		JSONData: zone("fine", `"key":"{http.vars.client_ip}","window":"24h","max_events":10000`)})
	if err != nil {
		t.Fatal(err)
	}
	pushed := pushedRequests(t, e)
	for what := range held {
		if strings.Contains(pushed, "probe-"+what) {
			t.Errorf("%s: the sync pushed it: %s", what, excerpt(pushed, "probe-"+what))
		}
	}
	if !strings.Contains(pushed, "probe-fine") {
		t.Error("the sync did not push alice's route within the rules")
	}
	acts, _ := models.ListActivity(e.db, 1, 500)
	skipped := map[string]bool{}
	for _, a := range acts {
		if a.Action == "tenant_route_skipped" {
			skipped[a.Target] = true
		}
	}
	for what, id := range ids {
		if !skipped["raw:"+strconv.FormatInt(id, 10)] {
			t.Errorf("%s (raw %d): no tenant_route_skipped entry", what, id)
		}
	}
	if skipped["raw:"+strconv.FormatInt(fine, 10)] {
		t.Error("the route within the rules was recorded as skipped")
	}
}

// T-1088 round 2 item 2: a non-admin's per-host rate limit (one bucket of
// max_events entries per client IP) is limited like a non-admin's zone. The
// form and the save paths refuse more, with their own message; a row stored
// with more is deployed with the limit, not held. Administrators keep the
// form's own limit.
func TestTenantPerHostRateLimitLimited(t *testing.T) {
	e := newSecEnv(t)
	alice := sql.NullInt64{Int64: e.ids["alice"], Valid: true}

	// The form, as alice: over the limit is refused with the reason, and
	// nothing is stored; at the limit is saved.
	form := func(domain, events string) url.Values {
		return url.Values{"domains": {domain}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.9"}, "forward_port": {"80"}, "enabled": {"on"},
			"rate_limit_enabled": {"on"}, "rate_limit_events": {events}, "rate_limit_window_sec": {"60"}}
	}
	rec := e.do(t, "alice", http.MethodPost, "/proxy-hosts", form("over.alice.test", "50000"))
	if !strings.Contains(rec.Body.String(), "at most 10,000 requests") {
		t.Errorf("alice's form with 50000: status %d, no clear refusal in the page", rec.Code)
	}
	countHosts := func(domain string) (n int, events int) {
		hosts, err := models.ListProxyHosts(e.db, 1, 0, true, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hosts {
			if h.Domains == domain {
				n++
				events = h.RateLimitEvents
			}
		}
		return
	}
	if n, _ := countHosts("over.alice.test"); n != 0 {
		t.Error("alice's host with 50000 requests per window was stored")
	}
	// With an Advanced config, whose check builds the host's route first,
	// the reason is the same.
	adv := form("adv.alice.test", "50000")
	adv.Set("advanced_config", "header X-A 1")
	if rec := e.do(t, "alice", http.MethodPost, "/proxy-hosts", adv); !strings.Contains(rec.Body.String(), "at most 10,000 requests") {
		t.Errorf("alice's form with 50000 and an Advanced config: status %d, no clear refusal in the page", rec.Code)
	}
	if n, _ := countHosts("adv.alice.test"); n != 0 {
		t.Error("alice's host with 50000 requests per window and an Advanced config was stored")
	}
	// The preview shows the route as it would be deployed.
	rec = e.do(t, "alice", http.MethodPost, "/api/proxy-hosts/preview", form("pv.alice.test", "50000"))
	var pv struct {
		Route any `json:"route"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pv); err != nil {
		t.Fatalf("preview: %v: %s", err, rec.Body.String())
	}
	for name, ev := range zoneMaxEvents(t, pv.Route) {
		if ev != 10000 {
			t.Errorf("alice's preview: zone %s has max_events %v, want 10000 as deployed", name, ev)
		}
	}
	if len(zoneMaxEvents(t, pv.Route)) != 1 {
		t.Errorf("alice's preview has no rate limit zone: %s", rec.Body.String())
	}
	e.do(t, "alice", http.MethodPost, "/proxy-hosts", form("ok.alice.test", "10000"))
	if n, ev := countHosts("ok.alice.test"); n != 1 || ev != 10000 {
		t.Errorf("alice's host with 10000: stored %d, events %d", n, ev)
	}
	// T-1091: an administrator's form is held to caddy.MaxRateLimitEvents.
	e.do(t, "admin", http.MethodPost, "/proxy-hosts", form("big.example.test", "1000000"))
	if n, ev := countHosts("big.example.test"); n != 1 || ev != caddy.MaxRateLimitEvents {
		t.Errorf("the administrator's host with 1000000: stored %d, events %d, want %d", n, ev, caddy.MaxRateLimitEvents)
	}
	e.do(t, "admin", http.MethodPost, "/proxy-hosts", form("mid.example.test", "50000"))
	if n, ev := countHosts("mid.example.test"); n != 1 || ev != 50000 {
		t.Errorf("the administrator's host with 50000: stored %d, events %d (administrators keep more than a non-admin)", n, ev)
	}
	// The form's own field says so.
	if rec := e.do(t, "alice", http.MethodGet, "/proxy-hosts/new", nil); !strings.Contains(rec.Body.String(), `name="rate_limit_events" min="1" max="10000"`) {
		t.Error("alice's form does not limit the field to 10000")
	}
	if rec := e.do(t, "admin", http.MethodGet, "/proxy-hosts/new", nil); !strings.Contains(rec.Body.String(), `name="rate_limit_events" min="1" max="100000"`) {
		t.Error("the administrator's form does not limit the field to 100000 (T-1091)")
	}
	// The common save check (API, import, clone, AI tool).
	p := &models.ProxyHost{Domains: "api.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true,
		RateLimitEnabled: true, RateLimitEvents: 10001, RateLimitWindowSec: 60}
	aliceUser, _ := models.GetUserByID(e.db, alice.Int64)
	if msg := e.s.validateProxyUpstreamsForUser(aliceUser, p); !strings.Contains(msg, "at most 10,000") {
		t.Errorf("save check with 10001: %q", msg)
	}
	p.RateLimitEnabled = false
	if msg := e.s.validateProxyUpstreamsForUser(aliceUser, p); msg != "" {
		t.Errorf("save check with the rate limit off: %q", msg)
	}

	// Stored rows: alice's is deployed with 10000 (and 24h), not held;
	// the administrator's, stored with 1000000, is deployed with
	// caddy.MaxRateLimitEvents (T-1091).
	if _, err := models.CreateProxyHost(e.db, 1, e.ids["admin"], &models.ProxyHost{Domains: "stored.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.72", ForwardPort: 80, Enabled: true,
		RateLimitEnabled: true, RateLimitEvents: 1000000, RateLimitWindowSec: 60}); err != nil {
		t.Fatal(err)
	}
	aliceBig, err := models.CreateProxyHost(e.db, 1, alice.Int64, &models.ProxyHost{Domains: "stored.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.71", ForwardPort: 80, Enabled: true,
		RateLimitEnabled: true, RateLimitEvents: 1000000, RateLimitWindowSec: 200000})
	if err != nil {
		t.Fatal(err)
	}
	proxies, redirs, raws, _, _ := e.s.serverResources(1)
	kp, kr, kraw := e.s.withoutForeignHostClaims(0, proxies, redirs, raws)
	routes := e.s.buildMergedRoutes(kp, kr, kraw)
	got := zoneMaxEvents(t, routes)
	pa := tenantRateLimitZonePrefix(alice.Int64)
	if ev, ok := got[pa+fmt.Sprintf("caddyui_rl_%d", aliceBig)]; !ok || ev != 10000 {
		t.Errorf("alice's stored host with 1000000: deployed=%v max_events=%v, want deployed with 10000 (zones %v)", ok, ev, got)
	}
	b, _ := json.Marshal(routes)
	if !strings.Contains(string(b), `"window":"86400s"`) {
		t.Errorf("alice's stored host with a 200000 s window is not deployed with 86400s")
	}
	adminZones := 0
	for name, ev := range got {
		if strings.HasPrefix(name, "caddyui_t") {
			continue
		}
		adminZones++
		if ev > caddy.MaxRateLimitEvents {
			t.Errorf("an administrator's zone %s is deployed with %v, over %d", name, ev, caddy.MaxRateLimitEvents)
		}
	}
	if adminZones == 0 {
		t.Errorf("no administrator's host is deployed (zones %v)", got)
	}
	if msg, ok := caddyValidateRoutes(t, routes); ok && msg != "" {
		t.Errorf("caddy validate of what is deployed: %s", msg)
	}
	acts, _ := models.ListActivity(e.db, 1, 500)
	for _, a := range acts {
		if a.Target == "proxy:"+strconv.FormatInt(aliceBig, 10) && a.Action == "tenant_route_skipped" {
			t.Error("alice's stored host was held instead of deployed with the limit")
		}
	}
	// proxyForBuild leaves an administrator's (owner not set) host alone.
	if q := e.s.proxyForBuild(models.ProxyHost{RateLimitEnabled: true, RateLimitEvents: 1000000, RateLimitWindowSec: 60}); q.RateLimitEvents != 1000000 {
		t.Errorf("proxyForBuild changed an administrator's host: %d", q.RateLimitEvents)
	}
}

// T-1088 round 2 item 5: namespacing a route twice is namespacing it once.
func TestTenantRateLimitNamespaceIdempotent(t *testing.T) {
	e := newSecEnv(t)
	alice := sql.NullInt64{Int64: e.ids["alice"], Valid: true}
	g := e.s.newTenantGuard(false)
	js := `{"match":[{"host":["rl.alice.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{"a":{"key":"k","window":"1m","max_events":1},"caddyui_rl_3":{"key":"k","window":"1m","max_events":1}}}]}`
	once, ok, _, _ := e.s.sanitizeTenantRouteState(g, alice, "x", mustJSON(t, js))
	if !ok {
		t.Fatal("not deployed")
	}
	twice, ok, _, _ := e.s.sanitizeTenantRouteState(g, alice, "x", once)
	if !ok {
		t.Fatal("not deployed the second time")
	}
	pa := tenantRateLimitZonePrefix(alice.Int64)
	want := fmt.Sprint([]string{pa + "a", pa + "caddyui_rl_3"})
	if a, b := fmt.Sprint(zoneNames(once)), fmt.Sprint(zoneNames(twice)); a != want || b != want {
		t.Errorf("zones once %s, twice %s, want %s", a, b, want)
	}
	// Another owner's prefix is not "already namespaced": owner 5's name
	// "caddyui_t55_x" is prefixed, not left as owner 55's.
	v := mustJSON(t, `{"handle":[{"handler":"rate_limit","rate_limits":{"caddyui_t55_x":{}}}]}`)
	namespaceTenantRateLimitZones(v, tenantRateLimitZonePrefix(5))
	if got := zoneNames(v); len(got) != 1 || got[0] != "caddyui_t5_caddyui_t55_x" {
		t.Errorf("owner 5's zone caddyui_t55_x deployed as %v", got)
	}
}

// T-1088 round 2 item 3: the any-depth expression check leaves alone the
// keys Caddy reads as data (variable names, span attributes, a fastcgi
// environment, header and query names, map outputs), and the {env.…}
// placeholder check still covers their values.
func TestTenantExpressionDataKeysNotChecked(t *testing.T) {
	e := newSecEnv(t)
	const notCEL = `ph(req, 'env.SECRET') == 'a' && file('/etc/passwd')`
	data := map[string]string{
		"vars handler":    `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"vars","expression":"%s"},{"handler":"static_response","body":"x"}]}`,
		"span_attributes": `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"tracing","span":"s","span_attributes":{"expression":"%s"}},{"handler":"static_response","body":"x"}]}`,
		"fastcgi env":     `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.120:9000"}],"transport":{"protocol":"fastcgi","env":{"expression":"%s"}}}]}`,
		"static headers":  `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"static_response","headers":{"expression":["%s"]},"body":"x"}]}`,
		"map output":      `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"map","source":"{http.request.uri.path}","destinations":["{dest}"],"mappings":[{"input":"/a","outputs":[{"expression":"%s"}]}]},{"handler":"static_response","body":"x"}]}`,
		"vars matcher":    `{"match":[{"host":["s.alice.test"],"vars":{"expression":["%s"]}}],"handle":[{"handler":"static_response","body":"x"}]}`,
	}
	for name, tmpl := range data {
		if why := e.s.tenantRouteViolation(mustJSON(t, fmt.Sprintf(tmpl, notCEL))); why != "" {
			t.Errorf("%s: a value under a data key named expression is refused: %s", name, why)
		}
		if why := e.s.tenantRouteViolation(mustJSON(t, fmt.Sprintf(tmpl, "{env.SECRET}"))); !strings.Contains(why, "{env.") {
			t.Errorf("%s: {env.SECRET} under it: tenantRouteViolation = %q, want the placeholder refusal", name, why)
		}
	}
	// A field named expression (not a data key) is still checked.
	if why := e.s.tenantRouteViolation(mustJSON(t, `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"tracing","span":"s","expression":"`+notCEL+`"}]}`)); why == "" {
		t.Error("a handler field named expression is not checked")
	}
}

// T-1088 round 3 item 1, the reviewer's repro: one route with 20,000 zones
// of max_events 10,000 and no key (1.2 MB) passed every check, and its first
// request took 4.7 GB of heap. It is refused at save.
func TestTenantRateLimitManyZonesRefused(t *testing.T) {
	e := newSecEnv(t)
	var b strings.Builder
	b.WriteString(`{"match":[{"host":["many.alice.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{`)
	for i := 0; i < 20000; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"tenant-zone-%05d":{"max_events":10000,"window":"24h"}`, i)
	}
	b.WriteString(`}},{"handler":"static_response","body":"many"}]}`)
	js := b.String()
	if len(js) < 1<<20 {
		t.Fatalf("the repro route is %d bytes, want about 1.2 MB", len(js))
	}
	rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "many", "json_data": js, "enabled": true})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "at most 8 rate_limit zones") {
		t.Errorf("API save of 20,000 zones: status %d: %.300s", rec.Code, rec.Body.String())
	}
	if n := rawRouteCount(t, e); n != 0 {
		t.Errorf("%d route(s) stored", n)
	}
}

// T-1088 round 3 item 1: an account's zones on a server together allow at
// most 100,000 requests per window, its per-host rate limits included. Over
// it, the newest rows that add to the total are held at sync and recorded
// with the reason; the oldest are kept. Other accounts and administrators
// are not affected.
func TestTenantRateLimitAccountBudget(t *testing.T) {
	e := newSecEnv(t)
	alice, bob := e.ids["alice"], e.ids["bob"]
	raw := func(owner int64, label, zones string) int64 {
		t.Helper()
		id, err := models.CreateRawRoute(e.db, 1, owner, &models.RawRoute{Label: label, Enabled: true,
			JSONData: `{"match":[{"host":["` + label + `.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{` + zones + `}},{"handler":"static_response","body":"probe-` + label + `"}]}`})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	zone := func(name string, n int) string {
		return fmt.Sprintf(`"%s":{"key":"{http.vars.client_ip}","window":"1h","max_events":%d}`, name, n)
	}
	// Oldest: alice's proxy host with a per-host rate limit of 10,000.
	ph, err := models.CreateProxyHost(e.db, 1, alice, &models.ProxyHost{Domains: "ph.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.80", ForwardPort: 80, Enabled: true,
		RateLimitEnabled: true, RateLimitEvents: 10000, RateLimitWindowSec: 60})
	if err != nil {
		t.Fatal(err)
	}
	// Then nine Advanced routes of 10,000 each: 100,000 with the host.
	var aliceRaw []int64
	for i := 1; i <= 9; i++ {
		aliceRaw = append(aliceRaw, raw(alice, fmt.Sprintf("a%d.alice", i), zone(fmt.Sprintf("z%d", i), 10000)))
	}
	// One more of 10,000 (over: held), and a newer one that only names an
	// older route's zone (adds nothing: kept).
	over := raw(alice, "over.alice", zone("zover", 10000))
	shared := raw(alice, "shared.alice", zone("z1", 10000))
	// Bob and the administrator are counted on their own / not at all.
	var bobRaw []int64
	for i := 1; i <= 5; i++ {
		bobRaw = append(bobRaw, raw(bob, fmt.Sprintf("b%d.bob", i), zone("z", 9000)+","+zone("y", 1)))
	}
	var admHosts []int64
	for i := 1; i <= 12; i++ {
		raw(0, fmt.Sprintf("adm%d.example", i), zone(fmt.Sprintf("z%d", i), 10000))
		id, err := models.CreateProxyHost(e.db, 1, 0, &models.ProxyHost{Domains: fmt.Sprintf("admph%d.example.test", i), ForwardScheme: "http", ForwardHost: "10.0.0.90", ForwardPort: 8080, Enabled: true,
			RateLimitEnabled: true, RateLimitEvents: 1000000, RateLimitWindowSec: 60})
		if err != nil {
			t.Fatal(err)
		}
		admHosts = append(admHosts, id)
	}

	pushed := pushedRequests(t, e)
	if strings.Contains(pushed, "probe-over.alice") {
		t.Error("alice's newest route over the budget was deployed")
	}
	for _, want := range []string{"probe-a1.alice", "probe-a9.alice", "probe-shared.alice", "probe-b5.bob", "probe-adm12.example", tenantRateLimitZonePrefix(alice) + fmt.Sprintf("caddyui_rl_%d", ph)} {
		if !strings.Contains(pushed, want) {
			t.Errorf("%s is not deployed", want)
		}
	}
	for _, id := range admHosts {
		if !strings.Contains(pushed, fmt.Sprintf(`"caddyui_rl_%d"`, id)) {
			t.Errorf("the administrator's proxy host %d is not deployed", id)
		}
	}
	acts, _ := models.ListActivity(e.db, 1, 500)
	reasons := map[string]string{}
	for _, a := range acts {
		if a.Action == "tenant_route_skipped" {
			reasons[a.Target] = a.Detail
		}
	}
	if why := reasons["raw:"+strconv.FormatInt(over, 10)]; !strings.Contains(why, "100,000 requests per window") {
		t.Errorf("alice's held route: activity %q, want the budget reason", why)
	}
	for _, id := range append(append([]int64{shared}, aliceRaw...), bobRaw...) {
		if why, ok := reasons["raw:"+strconv.FormatInt(id, 10)]; ok {
			t.Errorf("raw %d held: %s", id, why)
		}
	}
	if why, ok := reasons["proxy:"+strconv.FormatInt(ph, 10)]; ok {
		t.Errorf("alice's oldest row, the proxy host, held: %s", why)
	}

	// The budget counts the per-host rate limit: without the host, alice's
	// routes fit.
	if on, err := models.ToggleProxyHost(e.db, ph); err != nil || on {
		t.Fatalf("toggle: on=%v err=%v", on, err)
	}
	if pushed := pushedRequests(t, e); !strings.Contains(pushed, "probe-over.alice") {
		t.Error("with alice's proxy host disabled, her routes fit and the last one is still held")
	}
}
