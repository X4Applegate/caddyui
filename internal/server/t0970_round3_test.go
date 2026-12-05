// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1043 round 3 (B1): a host matcher Caddy refuses when the config loads
// (an xn-- label idna.ToASCII rejects, or one name written twice in one
// matcher) at any depth of a non-admin's route — a nested subroute, a
// handle_response route, a "not" matcher, or host() in a CEL expression in
// either of its forms — makes Caddy refuse the whole http app. Each probe
// is one Advanced route; its marker (the response body) shows whether it
// was deployed.
func round3Probes() map[string]string {
	sub := func(marker, hosts string) string {
		return `{"match":[{"host":["` + marker + `.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"match":[{"host":` + hosts + `}],"handle":[{"handler":"static_response","body":"` + marker + `"}]}]}]}`
	}
	expr := func(marker, e string) string {
		b, _ := json.Marshal(e)
		return `{"match":[{"host":["` + marker + `.alice.test"],"expression":` + string(b) + `}],"handle":[{"handler":"static_response","body":"` + marker + `"}]}`
	}
	return map[string]string{
		"subroute invalid xn--":         sub("probe-n1", `["xn--zz.n1.alice.test"]`),
		"subroute capital XN--":         sub("probe-n1c", `["XN--ZZ.n1c.alice.test"]`),
		"subroute repeated":             sub("probe-n2", `["a.n2.alice.test","A.n2.alice.test"]`),
		"subroute repeated punycode":    sub("probe-n2p", `["xn--bcher-kva.n2p.alice.test","XN--BCHER-KVA.n2p.alice.test"]`),
		"subroute repeated unicode":     sub("probe-n2u", `["bücher.n2u.alice.test","xn--bcher-kva.n2u.alice.test"]`),
		"subroute host not a list":      sub("probe-n8", `"a.n8.alice.test"`),
		"subroute host not a string":    sub("probe-n9", `["a.n9.alice.test",9]`),
		"not invalid xn--":              `{"match":[{"host":["probe-n3.alice.test"],"not":[{"host":["xn--zz.n3.alice.test"]}]}],"handle":[{"handler":"static_response","body":"probe-n3"}]}`,
		"nested not repeated":           `{"match":[{"host":["probe-n3r.alice.test"],"not":[{"not":[{"host":["b.n3r.alice.test","B.n3r.alice.test"]}]}]}],"handle":[{"handler":"static_response","body":"probe-n3r"}]}`,
		"expression invalid":            expr("probe-n4", `host('xn--zz.n4.alice.test')`),
		"expression negated invalid":    expr("probe-n4n", `!host('xn--zz.n4n.alice.test')`),
		"expression repeated":           expr("probe-n4r", `host('c.n4r.alice.test', 'C.n4r.alice.test')`),
		"expression list argument":      expr("probe-n4l", `host(['d.n4l.alice.test'])`),
		"expression object form":        `{"match":[{"host":["probe-n5.alice.test"],"expression":{"expr":"host('xn--zz.n5.alice.test')","name":"n5"}}],"handle":[{"handler":"static_response","body":"probe-n5"}]}`,
		"expression in nested subroute": `{"match":[{"host":["probe-n6.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"match":[{"expression":"host('xn--zz.n6.alice.test')"}],"handle":[{"handler":"static_response","body":"probe-n6"}]}]}]}`,
		"handle_response route":         `{"match":[{"host":["probe-n7.alice.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.77:80"}],"handle_response":[{"match":{"status_code":[500]},"routes":[{"match":[{"host":["xn--zz.n7.alice.test"]}],"handle":[{"handler":"static_response","body":"probe-n7"}]}]}]}]}`,
	}
}

// round3ProxyAdvanced is what the fake Caddy adapts a proxy host's
// Advanced config to: a subroute whose host matcher Caddy refuses.
const round3ProxyAdvanced = `[{"handler":"subroute","routes":[{"match":[{"host":["xn--zz.p1.alice.test"]}],"handle":[{"handler":"static_response","body":"probe-p1"}]}]}]`

func round3AdaptResponse(handlers string) string {
	return `{"result":{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"handle":` + handlers + `}]}}}}}}`
}

// caddyValidateRoutes runs `caddy validate` over srv0 with these routes;
// "" when Caddy accepts them, else its output. ok is false without a caddy
// binary on PATH.
func caddyValidateRoutes(t *testing.T, routes []any) (out string, ok bool) {
	t.Helper()
	bin, err := exec.LookPath("caddy")
	if err != nil {
		return "", false
	}
	cfg := map[string]any{"admin": map[string]any{"disabled": true}, "apps": map[string]any{"http": map[string]any{"servers": map[string]any{
		"srv0": map[string]any{"listen": []any{":0"}, "routes": routes},
	}}}}
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(t.TempDir(), "caddy.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "validate", "--config", path)
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+t.TempDir(), "XDG_CONFIG_HOME="+t.TempDir(), "HOME="+t.TempDir())
	b, err := cmd.CombinedOutput()
	if err != nil {
		return string(b) + " (" + err.Error() + ")", true
	}
	return "", true
}

func TestTenantSaveRefusesBadHostMatchersAtAnyDepth(t *testing.T) {
	for what, js := range round3Probes() {
		t.Run(what, func(t *testing.T) {
			e := newSecEnv(t)
			rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "x", "json_data": js, "enabled": true})
			if rec.Code != http.StatusBadRequest {
				t.Errorf("API: status %d, want 400: %s", rec.Code, rec.Body.String())
			}
			rec = e.do(t, "alice", http.MethodPost, "/raw-routes", url.Values{"label": {"x"}, "json_data": {js}, "enabled": {"on"}})
			if rec.Code == http.StatusSeeOther {
				t.Errorf("form: accepted (redirect to %s)", rec.Header().Get("Location"))
			}
			if n := rawRouteCount(t, e); n != 0 {
				t.Errorf("%d route(s) stored", n)
			}
		})
	}
	// A proxy host whose Advanced config adapts to such a subroute.
	e := newSecEnv(t)
	e.adaptResponse = round3AdaptResponse(round3ProxyAdvanced)
	e.do(t, "alice", http.MethodPost, "/proxy-hosts", url.Values{"domains": {"p1.alice.test"}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.9"}, "forward_port": {"80"}, "enabled": {"on"}, "advanced_config": {"respond 200"}})
	if p, _ := models.ListProxyHosts(e.db, 1, 0, true, nil); len(p) != 0 {
		t.Errorf("a proxy host whose Advanced config has a subroute host matcher Caddy refuses was saved")
	}
	// Controls: valid names at depth, two host() calls naming one host
	// (each is its own matcher), and an administrator.
	e = newSecEnv(t)
	for i, js := range []string{
		`{"match":[{"host":["ok1.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"match":[{"host":["a.ok1.alice.test","b.ok1.alice.test","xn--bcher-kva.ok1.alice.test"]}],"handle":[{"handler":"static_response","body":"x"}]}]}]}`,
		`{"match":[{"host":["ok2.alice.test"],"not":[{"host":["x.ok2.alice.test"]}],"expression":"host('ok2.alice.test') || host('OK2.alice.test')"}],"handle":[{"handler":"static_response","body":"x"}]}`,
	} {
		rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "ok" + strconv.Itoa(i), "json_data": js, "enabled": true})
		if rec.Code != http.StatusCreated {
			t.Errorf("control %d: status %d, want 201: %s", i, rec.Code, rec.Body.String())
		}
	}
	// T-1061: an administrator is refused a name Caddy itself refuses (the
	// whole server config would not load), with a message naming it ...
	rec := e.apiJSON(t, "admin", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "adm", "json_data": round3Probes()["subroute repeated"], "enabled": true})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "listed twice") {
		t.Errorf("admin, a name Caddy refuses: status %d, want 400 naming it: %s", rec.Code, rec.Body.String())
	}
	// ... but not held to the non-admin rules: a Unicode name, which a
	// non-admin may not write, is saved.
	rec = e.apiJSON(t, "admin", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "adm2", "json_data": `{"match":[{"host":["adm.test"]}],"handle":[{"handler":"subroute","routes":[{"match":[{"host":["bücher.adm.test","b.adm.test"]}],"handle":[{"handler":"static_response","body":"x"}]}]}]}`, "enabled": true})
	if rec.Code != http.StatusCreated {
		t.Errorf("admin: status %d, want 201 (administrators are not held to the non-admin rules): %s", rec.Code, rec.Body.String())
	}
}

// Stored rows (an older version, or any path that did not check) are not
// deployed, are recorded like other rows a non-admin may not deploy, and
// real Caddy accepts what is left. Each probe on its own is refused by
// Caddy, so the hold is what keeps the server deploying.
func TestSyncHoldsStoredBadHostMatchersAtAnyDepth(t *testing.T) {
	e := newSecEnv(t)
	alice := e.ids["alice"]
	probes := round3Probes()
	ids := map[string]int64{}
	for what, js := range probes {
		id, err := models.CreateRawRoute(e.db, 1, alice, &models.RawRoute{Label: what, JSONData: js, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ids[what] = id
	}
	// A proxy host whose Advanced config adapts to a subroute naming a
	// host Caddy refuses.
	e.adaptResponse = round3AdaptResponse(round3ProxyAdvanced)
	pid, err := models.CreateProxyHost(e.db, 1, alice, &models.ProxyHost{Domains: "p1.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.78", ForwardPort: 80, Enabled: true, AdvancedConfig: "respond 200"})
	if err != nil {
		t.Fatal(err)
	}
	fine, err := models.CreateRawRoute(e.db, 1, alice, &models.RawRoute{Label: "fine", JSONData: `{"match":[{"host":["fine.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"match":[{"host":["a.fine.alice.test"]}],"handle":[{"handler":"static_response","body":"probe-fine"}]}]}]}`, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	addProxy(t, e, 0, "admin.example.test", "10.0.0.79")

	proxies, redirs, raws, _, _ := e.s.serverResources(1)
	kp, kr, kraw := e.s.withoutForeignHostClaims(0, proxies, redirs, raws)
	routes := e.s.buildMergedRoutes(kp, kr, kraw)
	b, _ := json.Marshal(routes)
	out := string(b)
	for what, js := range probes {
		marker := js[strings.Index(js, `"body":"`)+8:]
		marker = marker[:strings.Index(marker, `"`)]
		if strings.Contains(out, `"body":"`+marker+`"`) {
			t.Errorf("%s (raw %d) is deployed", what, ids[what])
		}
	}
	if strings.Contains(out, "probe-p1") || strings.Contains(out, "203.0.113.78") {
		t.Errorf("the proxy host whose Advanced config Caddy refuses is deployed")
	}
	for _, s := range []string{"probe-fine", "10.0.0.79"} {
		if !strings.Contains(out, s) {
			t.Errorf("%s is not deployed", s)
		}
	}
	if msg, ok := caddyValidateRoutes(t, routes); ok && msg != "" {
		t.Errorf("caddy validate of what is deployed: %s", msg)
	}

	// Through a real sync: nothing held is pushed, and each held row is
	// recorded in the activity log.
	pushed := pushedRequests(t, e)
	for _, s := range []string{"probe-n", "probe-p1", "203.0.113.78"} {
		if strings.Contains(pushed, s) {
			t.Errorf("the sync pushed a held row (%s): %s", s, excerpt(pushed, s))
		}
	}
	if !strings.Contains(pushed, "probe-fine") {
		t.Error("the sync did not push alice's fine route")
	}
	acts, _ := models.ListActivity(e.db, 1, 500)
	skipped := map[string]bool{}
	for _, a := range acts {
		if a.Action == "tenant_route_skipped" || a.Action == "host_claim_held" {
			skipped[a.Target] = true
		}
	}
	for what, id := range ids {
		if !skipped["raw:"+strconv.FormatInt(id, 10)] {
			t.Errorf("%s (raw %d): no activity entry for the held row", what, id)
		}
	}
	if !skipped["proxy:"+strconv.FormatInt(pid, 10)] {
		t.Errorf("proxy %d: no activity entry for the held row", pid)
	}
	if skipped["raw:"+strconv.FormatInt(fine, 10)] {
		t.Error("alice's fine route was recorded as held")
	}

	// Each probe on its own, as deployed without the check, is refused by
	// real Caddy.
	if _, ok := caddyValidateRoutes(t, nil); !ok {
		t.Skip("SKIPPED: no `caddy` binary on PATH, so `caddy validate` did not run")
	}
	for what, js := range probes {
		// Caddy converts a host value as written, and "XN--ZZ" passes only
		// because its punycode prefix is in capitals. The check refuses it
		// as tenantClaimHostProblem refuses a top-level name: its
		// lower-cased form, which CaddyUI writes in places (the Caddyfile
		// export, for one), is refused by Caddy. That form is validated.
		if what == "subroute capital XN--" {
			if !strings.Contains(js, "XN--ZZ") {
				t.Fatalf("%s: the probe no longer has XN--ZZ", what)
			}
			if msg, _ := caddyValidateRoutes(t, []any{mustJSON(t, js)}); msg != "" {
				t.Errorf("%s: real Caddy now refuses the value as written too: %s", what, msg)
			}
			js = strings.ToLower(js)
		}
		r := mustJSON(t, js)
		if msg, _ := caddyValidateRoutes(t, []any{r}); msg == "" {
			t.Errorf("%s: real Caddy accepts the probe; it does not test what it should", what)
		}
	}
	var adv []any
	_ = json.Unmarshal([]byte(round3ProxyAdvanced), &adv)
	if msg, _ := caddyValidateRoutes(t, []any{caddy.BuildProxyRoute(models.ProxyHost{Domains: "p1.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.78", ForwardPort: 80, Enabled: true}, adv)}); msg == "" {
		t.Error("real Caddy accepts the proxy host probe; it does not test what it should")
	}
}

// The CEL guard reads host() as Caddy's macro does: string literals only,
// each one Caddy can convert, none twice.
func TestCELHostArguments(t *testing.T) {
	for _, ex := range []string{
		`host('xn--zz.a.test')`,
		`host('XN--ZZ.a.test')`,
		`!host('xn---abc.a.test')`,
		`path('/x') && host('ok.a.test', 'xn--zz.a.test')`,
		`host('c.a.test', 'C.a.test')`,
		`host(['d.a.test'])`,
		`host()`,
		`host(1)`,
	} {
		if celTenantProblem(ex) == "" {
			t.Errorf("celTenantProblem(%q) = \"\", want a refusal", ex)
		}
	}
	for _, ex := range []string{
		`host('ok.a.test')`,
		`host('a.test', 'b.a.test', 'xn--bcher-kva.a.test')`,
		`host('ok.a.test') || host('OK.a.test')`,
		`!host('*.a.test') && path('/x')`,
	} {
		if why := celTenantProblem(ex); why != "" {
			t.Errorf("celTenantProblem(%q) = %q, want \"\"", ex, why)
		}
	}
}

func mustJSON(t *testing.T, js string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(js), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// N3: between two non-admins' proxy hosts or redirects, the older row
// keeps a name only while it is itself deployed. A row held for another
// reason (an administrator's row has one of its names, or Caddy would
// refuse one of them) no longer keeps its other names from a younger
// row of another account, which would leave them served by nobody.
func TestSyncTwinsGiveWayOnlyToDeployedOlderRows(t *testing.T) {
	e := newSecEnv(t)
	alice, bob := e.ids["alice"], e.ids["bob"]
	addProxy(t, e, 0, "taken.example", "10.0.0.81") // proxy 1
	// Older, held because an administrator's row has taken.example; the
	// redirect (id 1) is older than bob's proxy (id 2), across kinds.
	aliceRedir := addRedirect(t, e, alice, "bücher.example,taken.example", "alice-r1.example")
	bobProxy := addProxy(t, e, bob, "xn--bcher-kva.example", "203.0.113.82")
	// Older, held because Caddy refuses one of its names.
	aliceProxy := addProxy(t, e, alice, "zürich.example,xn--zz.alice.test", "203.0.113.83")
	bobProxy2 := addProxy(t, e, bob, "xn--zrich-kva.example", "203.0.113.84")
	// Control: an older row that is deployed keeps its name.
	aliceKept := addProxy(t, e, alice, "köln.example", "203.0.113.85")
	bobHeld := addProxy(t, e, bob, "xn--kln-sna.example", "203.0.113.86")

	key := func(kind string, id int64) string { return kind + ":" + strconv.FormatInt(id, 10) }
	got := keptAtSync(t, e)
	for _, k := range []string{key("redirect", aliceRedir), key("proxy", aliceProxy), key("proxy", bobHeld)} {
		if got[k] {
			t.Errorf("%s is deployed; it should be held", k)
		}
	}
	for _, k := range []string{key("proxy", bobProxy), key("proxy", bobProxy2), key("proxy", aliceKept)} {
		if !got[k] {
			t.Errorf("%s is held; the older row with its name is not deployed, so it keeps the name", k)
		}
	}
	out := pushedRequests(t, e)
	for _, s := range []string{"203.0.113.82", "203.0.113.84", "203.0.113.85", "10.0.0.81"} {
		if !strings.Contains(out, s) {
			t.Errorf("the sync did not push %s", s)
		}
	}
	for _, s := range []string{"alice-r1.example", "203.0.113.83", "203.0.113.86"} {
		if strings.Contains(out, s) {
			t.Errorf("the sync pushed a held row (%s)", s)
		}
	}
}
