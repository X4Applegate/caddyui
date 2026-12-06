// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1061 (T-1073 item 1): an administrator's proxy host, redirect or
// Advanced route with a host name Caddy's host matcher refuses (an xn--
// label that does not decode, or one name twice in one matcher) is refused
// on save with a message that names it. Caddy would refuse the whole
// server config for it.
func TestAdminHostNamesRefusedOnSave(t *testing.T) {
	e := newSecEnv(t)
	admin, _ := models.GetUserByID(e.db, e.ids["admin"])
	for _, c := range []struct {
		domains string
		want    string // "" = accepted
	}{
		{"xn--zz.example.test", "not a valid internationalised"},
		{"ok.example.test, xn---abc.example.test", "not a valid internationalised"},
		{"XN--ZZ.example.test", "not a valid internationalised"}, // lower-cased by the route builder
		{"a.example.test, A.example.test", "same name"},
		{"bücher.example.test, xn--bcher-kva.example.test", "same name"},
		{"example.test, example.test:8443", "same name"}, // the route drops the port
		// Controls: names Caddy accepts.
		{"bücher.example.test", ""},
		{"XN--BCHER-KVA.example.test", ""},
		{"*.example.test, example.test", ""},
		{"a.example.test, b.example.test", ""},
		{"10.0.0.5", ""},
		{"[::1]:8443", ""},
	} {
		p := &models.ProxyHost{Domains: c.domains, ForwardScheme: "http", ForwardHost: "10.0.0.9", ForwardPort: 80, Enabled: true}
		got := e.s.validateProxyUpstreamsForUser(admin, p)
		rh := &models.RedirectionHost{Domains: c.domains, ForwardScheme: "https", ForwardDomain: "example.org", ForwardHTTPCode: 301, Enabled: true}
		gotR := e.s.validateRedirectionForUser(admin, rh)
		for what, msg := range map[string]string{"proxy host": got, "redirect": gotR} {
			if c.want == "" && msg != "" {
				t.Errorf("%s %q: refused: %s", what, c.domains, msg)
			}
			if c.want != "" && (!strings.Contains(msg, c.want) || !strings.Contains(msg, "Caddy refuses the whole configuration")) {
				t.Errorf("%s %q: %q, want a refusal saying %q", what, c.domains, msg, c.want)
			}
		}
	}

	// Through the form and the API.
	rec := e.do(t, "admin", http.MethodPost, "/proxy-hosts", url.Values{"domains": {"xn--zz.example.test"}, "forward_scheme": {"http"}, "forward_host": {"10.0.0.9"}, "forward_port": {"80"}, "enabled": {"on"}})
	if !strings.Contains(rec.Body.String(), "not a valid internationalised") {
		t.Errorf("the proxy host form: status %d, no refusal in the page", rec.Code)
	}
	if hosts, _ := models.ListProxyHosts(e.db, 1, 0, true, nil); len(hosts) != 0 {
		t.Errorf("the proxy host was stored: %+v", hosts)
	}
}

func TestAdminRawRouteHostNamesRefusedOnSave(t *testing.T) {
	e := newSecEnv(t)
	admin, _ := models.GetUserByID(e.db, e.ids["admin"])
	sr := `,"handle":[{"handler":"static_response","body":"x"}]`
	for _, c := range []struct {
		name, js, want string
	}{
		{"top-level bad xn--", `{"match":[{"host":["xn--zz.example"]}]` + sr + `}`, "not a valid internationalised"},
		{"top-level twice", `[{"match":[{"host":["a.example","A.example"]}]` + sr + `}]`, "listed twice"},
		{"Unicode and punycode", `{"match":[{"host":["bücher.example","xn--bcher-kva.example"]}]` + sr + `}`, "listed twice"},
		{"in a not", `{"match":[{"not":[{"host":["xn--zz.example"]}]}]` + sr + `}`, "not a valid internationalised"},
		{"in a subroute", `{"match":[{"host":["s.example"]}],"handle":[{"handler":"subroute","routes":[{"match":[{"host":["x.example","X.EXAMPLE"]}],"handle":[{"handler":"static_response"}]}]}]}`, "listed twice"},
		{"in a retry_match", `{"match":[{"host":["r.example"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.9:80"}],"load_balancing":{"retry_match":[{"host":["xn--zz.example"]}]}}]}`, "not a valid internationalised"},
		// Controls: Caddy accepts these, as written.
		{"plain", `{"match":[{"host":["a.example","b.example"]}]` + sr + `}`, ""},
		{"Unicode", `{"match":[{"host":["bücher.example"]}]` + sr + `}`, ""},
		{"upper-case XN-- (Caddy reads it as written)", `{"match":[{"host":["XN--ZZ.example"]}]` + sr + `}`, ""},
		{"same name in two matchers", `[{"match":[{"host":["a.example"]}]` + sr + `},{"match":[{"host":["a.example"]}]` + sr + `}]`, ""},
		{"wildcard", `{"match":[{"host":["*.example","example"]}]` + sr + `}`, ""},
		{"no host", `{"handle":[{"handler":"static_response"}]}`, ""},
	} {
		msg := e.s.validateRawRouteForUser(admin, &models.RawRoute{Label: "x", JSONData: c.js, Enabled: true})
		if c.want == "" && msg != "" {
			t.Errorf("%s: refused: %s", c.name, msg)
		}
		if c.want != "" && !strings.Contains(msg, c.want) {
			t.Errorf("%s: %q, want a refusal saying %q", c.name, msg, c.want)
		}
		// The refusals and the controls are what Caddy itself does.
		var route any
		if err := json.Unmarshal([]byte(c.js), &route); err != nil {
			t.Fatal(err)
		}
		routes, ok := route.([]any)
		if !ok {
			routes = []any{route}
		}
		if out, ran := caddyValidateRoutes(t, routes); ran && (out != "") != (c.want != "") {
			t.Errorf("%s: caddy validate disagrees (refused=%v): %s", c.name, out != "", out)
		}
	}
	// Through the API.
	rec := e.apiJSON(t, "admin", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "x", "json_data": `{"match":[{"host":["xn--zz.example"]}]` + sr + `}`, "enabled": true})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "not a valid internationalised") {
		t.Errorf("API: status %d: %s", rec.Code, rec.Body.String())
	}
}

// At sync, an administrator's row is never held for its names (a save-time
// check only): a stored one is deployed as written.
func TestAdminBadHostNamesNotHeldAtSync(t *testing.T) {
	e := newSecEnv(t)
	if _, err := models.CreateRawRoute(e.db, 1, e.ids["admin"], &models.RawRoute{Label: "stored", Enabled: true,
		JSONData: `{"match":[{"host":["xn--zz.example"]}],"handle":[{"handler":"static_response","body":"probe-admin-stored"}]}`}); err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateProxyHost(e.db, 1, e.ids["admin"], &models.ProxyHost{Domains: "a.example.test, A.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.9", ForwardPort: 80, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	proxies, redirs, raws, _, _ := e.s.serverResources(1)
	kp, kr, kraw := e.s.withoutForeignHostClaims(0, proxies, redirs, raws)
	out := deployedJSON(e.s.buildMergedRoutes(kp, kr, kraw))
	if !strings.Contains(out, "probe-admin-stored") || !strings.Contains(out, `"a.example.test"`) {
		t.Errorf("an administrator's stored row was held: %s", out)
	}
}
