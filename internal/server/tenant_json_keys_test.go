// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1004: Caddy reads JSON field names the way Go's encoding/json does —
// an exact match first, else any name equal under Unicode simple case
// folding — while the tenant checks look keys up exactly. A field name
// spelt any other way than Caddy's must therefore never reach a check.

// tenantKeyCaseBypasses are routes a non-admin must not deploy, each
// written with a field name Caddy reads as the lower-case one the checks
// look for.
var tenantKeyCaseBypasses = map[string]string{
	"Upstreams/Dial":           `{"handle":[{"handler":"reverse_proxy","Upstreams":[{"Dial":"127.0.0.1:2019"}]}]}`,
	"Dial only":                `{"handle":[{"handler":"reverse_proxy","upstreams":[{"DIAL":"127.0.0.1:2019"}]}]}`,
	"long s (U+017F)":          `{"handle":[{"handler":"reverse_proxy","upſtreams":[{"dial":"127.0.0.1:2019"}]}]}`,
	"Kelvin sign (U+212A)":     `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"health_checKs":{"active":{"upstream":"127.0.0.1:2019"}}}]}`,
	"Headers.Request.Set.Host": `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"Headers":{"Request":{"Set":{"Host":["localhost:2019"]}}}}]}`,
	"request set only":         `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"headers":{"request":{"ſet":{"Host":["localhost:2019"]}}}}]}`,
	"Dynamic_Upstreams":        `{"handle":[{"handler":"reverse_proxy","Dynamic_Upstreams":{"source":"a","name":"localhost"}}]}`,
	"Transport.Network_Proxy":  `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"Transport":{"protocol":"http","Network_Proxy":{"from":"url","url":"http://127.0.0.1:2019"}}}]}`,
	"Health_Checks upstream":   `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"Health_Checks":{"active":{"upstream":"127.0.0.1:2019"}}}]}`,
	"active Upstream":          `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"health_checks":{"active":{"Upstream":"127.0.0.1:2019"}}}]}`,
	"subroute Routes":          `{"handle":[{"handler":"subroute","Routes":[{"handle":[{"handler":"reverse_proxy","Upstreams":[{"dial":"127.0.0.1:2019"}]}]}]}]}`,
	"handle_response Routes":   `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"handle_response":[{"Routes":[{"handle":[{"handler":"reverse_proxy","Upstreams":[{"dial":"127.0.0.1:2019"}]}]}]}]}]}`,
	"route Handle":             `{"Handle":[{"handler":"reverse_proxy","Upstreams":[{"dial":"127.0.0.1:2019"}]}]}`,
}

func decodeRoute(t *testing.T, js string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(js), &v); err != nil {
		t.Fatalf("fixture %s: %v", js, err)
	}
	return v
}

func TestTenantRouteViolationRefusesCaseFoldedFieldNames(t *testing.T) {
	e := newSecEnv(t)
	for name, js := range tenantKeyCaseBypasses {
		why := e.s.tenantRouteViolation(decodeRoute(t, js))
		if why == "" {
			t.Errorf("%s: a non-admin's route with a case-folded field name was allowed: %s", name, js)
		} else if !strings.Contains(why, "JSON field name") {
			t.Errorf("%s: refused, but not by the field-name rule: %s", name, why)
		}
	}
}

// The same names written as Caddy documents them are refused by the
// ordinary checks — the bypasses above are the same attacks.
func TestTenantKeyCaseBypassesAreRealAttacksWhenLowerCased(t *testing.T) {
	e := newSecEnv(t)
	lower := strings.NewReplacer("ſ", "s", "K", "k")
	for name, js := range tenantKeyCaseBypasses {
		route := lowerKeys(decodeRoute(t, lower.Replace(js)))
		if why := e.s.tenantRouteViolation(route); why == "" {
			t.Errorf("%s: lower-cased, the route is allowed — not a bypass of an existing check", name)
		}
	}
}

// lowerKeys lower-cases every object key except the header name "Host"
// (data, in a headers set map).
func lowerKeys(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, c := range t {
			if k == "Host" {
				out[k] = c
				continue
			}
			out[strings.ToLower(k)] = lowerKeys(c)
		}
		return out
	case []any:
		for i := range t {
			t[i] = lowerKeys(t[i])
		}
		return t
	}
	return v
}

// The rule rests on how Go's encoding/json matches names (the toolchain
// that builds this test; CaddyUI's Caddy image is built with the same
// rules: v1 matching, also on json/v2). Pin it, so a change of rules
// fails here rather than silently.
func TestEncodingJSONFieldMatchingIsWhatTheKeyRuleAssumes(t *testing.T) {
	type target struct {
		Upstreams        string `json:"upstreams"`
		DynamicUpstreams string `json:"dynamic_upstreams"`
		HealthChecks     string `json:"health_checks"`
	}
	decode := func(key string) (target, error) {
		var got target
		dec := json.NewDecoder(strings.NewReader(`{` + strconv.Quote(key) + `:"x"}`))
		dec.DisallowUnknownFields() // as caddy.StrictUnmarshalJSON
		err := dec.Decode(&got)
		return got, err
	}
	for _, k := range []string{"Upstreams", "UPSTREAMS", "upſtreams", "UPſTREAMS", "Dynamic_Upstreams", "health_checKs"} {
		got, err := decode(k)
		if err != nil || got == (target{}) {
			t.Errorf("%q: encoding/json no longer folds it onto a field (err=%v) — revisit tenant_json_keys.go", k, err)
		}
		if tenantFieldNameRe.MatchString(k) {
			t.Errorf("%q: Caddy reads it as a field of another spelling, but the rule allows it", k)
		}
	}
	// Underscores and dashes are compared as they are (v1 matching).
	for _, k := range []string{"dynamicupstreams", "dynamic-upstreams", "health__checks", "healthchecks"} {
		if _, err := decode(k); err == nil {
			t.Errorf("%q: encoding/json matched it to a field — it now ignores delimiters, and the rule is no longer enough", k)
		}
	}
}

// No two different keys the rule allows can name the same field: the
// characters it allows fold onto nothing but themselves. strings.EqualFold
// (what encoding/json compares names with) works rune by rune, so checking
// every rune is a proof for every key.
func TestTenantFieldNameCharactersFoldOnlyOntoThemselves(t *testing.T) {
	allowed := func(r rune) bool { return tenantFieldNameRe.MatchString(string(r)) }
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		if !allowed(r) {
			continue
		}
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if allowed(f) {
				t.Errorf("allowed characters %q and %q fold onto each other", r, f)
			}
		}
		for o := rune(0); o < 0x80; o++ {
			if o != r && allowed(o) && strings.EqualFold(string(r), string(o)) {
				t.Errorf("allowed characters %q and %q are EqualFold", r, o)
			}
		}
	}
	// Every field name Caddy uses in a route is one the rule allows (the
	// list is the json tags of Caddy v2.11.9's http modules and the image's
	// plugins; spot-check the ones the checks read).
	for _, f := range []string{"handle", "match", "handler", "upstreams", "dial", "dynamic_upstreams", "headers", "request", "response", "set", "add", "replace", "health_checks", "active", "upstream", "follow_redirects", "transport", "network_proxy", "url", "routes", "handle_response", "proxy_protocol", "versions", "tls", "server_name", "resolver", "addresses"} {
		if !tenantFieldNameRe.MatchString(f) {
			t.Errorf("Caddy field %q is refused by the rule", f)
		}
	}
}

// tenantKeyShapeCases are routes as the rule must judge them: map keys
// that are data stay free, field names anywhere are held to the rule.
func TestTenantJSONKeyProblemShapes(t *testing.T) {
	good := map[string]string{
		"headers handler":          `{"handle":[{"handler":"headers","request":{"set":{"Host":["a.example"],"X-Forwarded-For":["x"]},"add":{"X-A":["1"]},"replace":{"X-R":[{"search":"a","replace":"b"}]},"delete":["X-Old"]},"response":{"set":{"Strict-Transport-Security":["max-age=1"]},"add":{"X-B":["2"]},"deferred":true,"require":{"status_code":[200],"headers":{"Content-Type":["text/html"]}}}}]}`,
		"reverse_proxy maps":       `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}],"headers":{"request":{"set":{"X-Real-IP":["{http.request.remote.host}"]}},"response":{"set":{"Server":["x"]},"require":{"headers":{"X-Y":["z"]}}}},"health_checks":{"active":{"uri":"/h","headers":{"User-Agent":["probe"]}}},"handle_response":[{"match":{"headers":{"X-Accel-Redirect":["*"]}},"routes":[{"handle":[{"handler":"static_response","headers":{"Cache-Control":["no-store"]}}]}]}],"load_balancing":{"retry_match":[{"header":{"X-Retry":["1"]}}]}}]}`,
		"fastcgi env":              `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:9000"}],"transport":{"protocol":"fastcgi","root":"/srv","env":{"SCRIPT_FILENAME":"/srv/index.php","HTTPS":"on"}}}]}`,
		"matchers":                 `{"match":[{"host":["a.example"],"header":{"User-Agent":["curl*"]},"header_regexp":{"User-Agent":{"name":"ua","pattern":"^x"}},"query":{"Token":["*"]},"vars":{"{http.request.uri}":["/x"]},"vars_regexp":{"{http.request.uri}":{"name":"u","pattern":"x"}},"not":[{"header":{"X-Internal":["1"]}}]}],"handle":[{"handler":"static_response","body":"ok"}]}`,
		"static_response":          `{"handle":[{"handler":"static_response","status_code":302,"headers":{"Location":["https://b.example/"]}}]}`,
		"vars handler":             `{"handle":[{"handler":"vars","MyVar":"x","Other":{"Any":{"Thing":1}}}]}`,
		"encode":                   `{"handle":[{"handler":"encode","encodings":{"gzip":{},"zstd":{}},"prefer":["zstd"],"match":{"headers":{"Content-Type":["text/*"]}}}]}`,
		"push":                     `{"handle":[{"handler":"push","resources":[{"method":"GET","target":"/a.css"}],"headers":{"set":{"X-Push":["1"]}}}]}`,
		"tracing":                  `{"handle":[{"handler":"tracing","span":"s","span_attributes":{"Service.Name":"x"}}]}`,
		"rate_limit":               `{"handle":[{"handler":"rate_limit","rate_limits":{"Zone_A":{"key":"{http.request.client_ip}","window":"1m","max_events":10,"match":[{"header":{"X-Api":["1"]}}]}}}]}`,
		"map":                      `{"handle":[{"handler":"map","source":"{http.request.host}","destinations":["{my}"],"mappings":[{"input":"a","outputs":[{"Any":"x"}]}],"defaults":["d"]}]}`,
		"subroute errors":          `{"handle":[{"handler":"subroute","routes":[{"match":[{"header":{"X-A":["1"]}}],"handle":[{"handler":"static_response","headers":{"X-B":["2"]}}]}],"errors":{"routes":[{"handle":[{"handler":"static_response","headers":{"X-C":["3"]}}]}]}}]}`,
		"intercept":                `{"handle":[{"handler":"intercept","handle_response":[{"match":{"status_code":[404],"headers":{"X-A":["1"]}},"routes":[{"handle":[{"handler":"static_response","body":"nf"}]}]}]}]}`,
		"authentication":           `{"handle":[{"handler":"authentication","providers":{"http_basic":{"accounts":[{"username":"u","password":"JDJhJDE0"}],"hash":{"algorithm":"bcrypt"},"realm":"r"}}}]}`,
		"rewrite and request_body": `{"handle":[{"handler":"rewrite","uri":"/x","query":{"set":[{"key":"A","val":"b"}]}},{"handler":"request_body","max_size":1024}]}`,
	}
	for name, js := range good {
		if why := tenantJSONKeyProblem(decodeRoute(t, js)); why != "" {
			t.Errorf("%s: wrongly refused: %s", name, why)
		}
	}
	bad := map[string]string{
		"route Match":                   `{"Match":[{"host":["a.example"]}],"handle":[]}`,
		"matcher name":                  `{"match":[{"Host":["a.example"]}],"handle":[]}`,
		"matcher name long s":           `{"match":[{"hoſt":["a.example"]}],"handle":[]}`,
		"header_regexp field":           `{"match":[{"header_regexp":{"User-Agent":{"Pattern":"x"}}}],"handle":[]}`,
		"not matcher":                   `{"match":[{"not":[{"Path":["/x"]}]}],"handle":[]}`,
		"Handler key":                   `{"handle":[{"Handler":"static_response"}]}`,
		"headers Request":               `{"handle":[{"handler":"headers","Request":{"set":{"X":["1"]}}}]}`,
		"headers response Require":      `{"handle":[{"handler":"headers","response":{"Require":{"status_code":[200]}}}]}`,
		"require Headers":               `{"handle":[{"handler":"headers","response":{"require":{"Headers":{"X":["1"]}}}}]}`,
		"replace field":                 `{"handle":[{"handler":"headers","request":{"replace":{"X-A":[{"Search":"a","replace":"b"}]}}}]}`,
		"transport Versions":            `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"a.example:80"}],"transport":{"protocol":"http","Versions":["h2c"]}}]}`,
		"transport tls Server_Name":     `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"a.example:443"}],"transport":{"protocol":"http","tls":{"Server_Name":"x"}}}]}`,
		"transport Proxy_Protocol":      `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"a.example:80"}],"transport":{"protocol":"http","Proxy_Protocol":"v2"}}]}`,
		"transport resolver":            `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"a.example:80"}],"transport":{"protocol":"http","resolver":{"Addresses":["127.0.0.1:53"]}}}]}`,
		"fastcgi Env":                   `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"a.example:9000"}],"transport":{"protocol":"fastcgi","Env":{"A":"b"}}}]}`,
		"static_response Headers":       `{"handle":[{"handler":"static_response","Headers":{"X":["1"]}}]}`,
		"rate_limit Rate_Limits":        `{"handle":[{"handler":"rate_limit","Rate_Limits":{"z":{}}}]}`,
		"rate_limit zone Match":         `{"handle":[{"handler":"rate_limit","rate_limits":{"z":{"Match":[{"host":["a"]}]}}}]}`,
		"load_balancing Retry_Match":    `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"a.example:80"}],"load_balancing":{"Retry_Match":[{}]}}]}`,
		"handle_response Match":         `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"a.example:80"}],"handle_response":[{"Match":{"status_code":[200]}}]}]}`,
		"encode Match":                  `{"handle":[{"handler":"encode","Match":{"status_code":[200]}}]}`,
		"subroute errors Routes":        `{"handle":[{"handler":"subroute","errors":{"Routes":[]}}]}`,
		"unlisted handler (plugin)":     `{"handle":[{"handler":"crowdsec","Ticker":"1s"}]}`,
		"unlisted map is field names":   `{"handle":[{"handler":"some_plugin","settings":{"X-Header":"1"}}]}`,
		"dash":                          `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial-x":"a.example:80"}]}]}`,
		"empty key":                     `{"handle":[{"handler":"static_response","":"x"}]}`,
		"look-alike (Cyrillic i)":       `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dіal":"a.example:80"}]}]}`,
		"reverse_proxy headers Request": `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"a.example:80"}],"headers":{"Request":{"set":{"Host":["x"]}}}}]}`,
		"reverse_proxy response Set":    `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"a.example:80"}],"headers":{"response":{"Set":{"X":["x"]}}}}]}`,
		"health_checks Active":          `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"a.example:80"}],"health_checks":{"Active":{"uri":"/"}}}]}`,
		"handle_response route Handle":  `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"a.example:80"}],"handle_response":[{"routes":[{"Handle":[]}]}]}]}`,
		"intercept routes Handle":       `{"handle":[{"handler":"intercept","handle_response":[{"routes":[{"handle":[{"Handler":"x"}]}]}]}]}`,
		"push headers Set":              `{"handle":[{"handler":"push","headers":{"Set":{"X":["1"]}}}]}`,
		"map mappings Outputs":          `{"handle":[{"handler":"map","mappings":[{"Outputs":["x"]}]}]}`,
		"vars matcher value fields":     `{"match":[{"vars_regexp":{"{x}":{"Pattern":"y"}}}],"handle":[]}`,
		"deep in a subroute":            `{"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"Dial":"a.example:80"}]}]}]}]}]}]}`,
	}
	for name, js := range bad {
		if why := tenantJSONKeyProblem(decodeRoute(t, js)); why == "" {
			t.Errorf("%s: allowed: %s", name, js)
		}
	}
	// A look-alike shows as its code point in the message.
	why := tenantJSONKeyProblem(decodeRoute(t, tenantKeyCaseBypasses["long s (U+017F)"]))
	if !strings.Contains(why, "\"up\\u017ftreams\"") {
		t.Errorf("message does not show the key unambiguously: %s", why)
	}
}

// The routes CaddyUI itself builds for a non-admin's proxy host pass the
// rule: every key in them is a field name or sits in a data map.
func TestCaddyUIBuiltTenantRoutesPassTheKeyRule(t *testing.T) {
	e := newSecEnv(t)
	p := models.ProxyHost{
		ID: 7, Domains: "h.example.test", ForwardScheme: "https", ForwardHost: "10.0.0.5", ForwardPort: 8443,
		Enabled: true, OwnerID: ownerNull(e.ids["alice"]),
		CustomReqHeaders:  `{"X-Req":"1","X-Gone":""}`,
		CustomRespHeaders: `{"X-Frame-Options":"DENY","Server":""}`,
		BlockQueryParams:  "Token,debug",
		RateLimitEnabled:  true, RateLimitEvents: 10, RateLimitWindowSec: 60,
		HealthCheckHeaders: `{"User-Agent":"probe"}`,
		ExtraUpstreams:     `["10.0.0.6:8443"]`,
		AccessList:         "10.0.0.0/8",
		IPBlocklist:        "192.0.2.0/24",
		BasicAuthUsers:     `[{"username":"u","password":"$2a$14$abcdefghijklmnopqrstuv"}]`,
		SSLEnabled:         true, SSLForced: true, BlockCommonExploits: true, SecurityHeadersEnabled: true, AddXRealSSLProtocol: true,
	}
	if msg := e.s.validateProxyUpstreamsForUser(&models.User{ID: e.ids["alice"], Role: models.RoleUser}, &p); msg != "" {
		t.Errorf("a non-admin's ordinary proxy host was refused: %s", msg)
	}
	out := e.s.buildMergedRoutes([]models.ProxyHost{p}, nil, nil)
	b, _ := json.Marshal(out)
	if !bytes.Contains(b, []byte("h.example.test")) {
		t.Errorf("the proxy host was not deployed: %s", b)
	}
	rd := models.RedirectionHost{Domains: "r.example.test", ForwardScheme: "https", ForwardDomain: "b.example.test", ForwardHTTPCode: 301, Enabled: true, OwnerID: ownerNull(e.ids["alice"]),
		AccessList: "10.0.0.0/8", CustomRespHeaders: `{"X-R":"1"}`, AdvancedConfig: `[{"handler":"headers","response":{"set":{"X-Adv":["1"]}}}]`}
	if msg := e.s.validateRedirectionForUser(&models.User{ID: e.ids["alice"], Role: models.RoleUser}, &rd); msg != "" {
		t.Errorf("a non-admin's ordinary redirect was refused: %s", msg)
	}
}

// --- every path a non-admin's route JSON takes -----------------------------

const tenantBypassRoute = `{"match":[{"host":["alice.example.test"]}],"handle":[{"handler":"reverse_proxy","Upstreams":[{"Dial":"127.0.0.1:2019"}],"Headers":{"Request":{"Set":{"Host":["127.0.0.1:2019"]}}}}]}`

// tenantHarmlessFoldedRoute breaks no rule but the field-name one: what
// stops it is the new rule alone.
const tenantHarmlessFoldedRoute = `{"match":[{"host":["alice.example.test"]}],"handle":[{"handler":"reverse_proxy","Upstreams":[{"Dial":"10.0.0.5:80"}]}]}`

const tenantCanonicalRoute = `{"match":[{"host":["alice.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}],"headers":{"request":{"set":{"X-Real-IP":["{http.request.remote.host}"]}}}}]}`

func TestTenantSavePathsRefuseCaseFoldedFieldNames(t *testing.T) {
	for _, js := range []string{tenantBypassRoute, tenantHarmlessFoldedRoute} {
		e := newSecEnv(t)
		// UI form, also with a fleet copy requested.
		srv2, err := models.CreateCaddyServer(e.db, &models.CaddyServer{Name: "second", AdminURL: "http://203.0.113.50:2019", Type: models.CaddyServerTypeManaged})
		if err != nil {
			t.Fatal(err)
		}
		rec := e.do(t, "alice", http.MethodPost, "/raw-routes", url.Values{"label": {"x"}, "json_data": {js}, "enabled": {"on"}, "deploy_to": {strconv.FormatInt(srv2, 10)}})
		if rec.Code == http.StatusSeeOther {
			t.Errorf("UI create: accepted (%s)", rec.Header().Get("Location"))
		} else if !strings.Contains(rec.Body.String(), "JSON field name") {
			t.Errorf("UI create: the owner is not told why: %s", excerpt(rec.Body.String(), "Not allowed"))
		}
		// REST API create.
		rec = e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "x", "json_data": js, "enabled": true})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "JSON field name") {
			t.Errorf("REST create: %d %s", rec.Code, rec.Body.String())
		}
		for _, sid := range []int64{1, srv2} {
			if rows, _ := models.ListRawRoutes(e.db, sid, 0, true, nil); len(rows) != 0 {
				t.Errorf("server %d: %d raw route(s) stored", sid, len(rows))
			}
		}

		// Update of an existing, allowed row: UI form and REST API.
		id, err := models.CreateRawRoute(e.db, 1, e.ids["alice"], &models.RawRoute{Label: "mine", JSONData: tenantCanonicalRoute, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		rec = e.do(t, "alice", http.MethodPost, fmt.Sprintf("/raw-routes/%d", id), url.Values{"label": {"mine"}, "json_data": {js}, "enabled": {"on"}})
		if rec.Code == http.StatusSeeOther {
			t.Errorf("UI update: accepted (%s)", rec.Header().Get("Location"))
		}
		rec = e.apiJSON(t, "alice", http.MethodPut, fmt.Sprintf("/api/v1/raw-routes/%d", id), map[string]any{"json_data": js, "enabled": true})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("REST update: %d %s", rec.Code, rec.Body.String())
		}
		if got, _ := models.GetRawRoute(e.db, id); got == nil || got.JSONData != tenantCanonicalRoute {
			t.Errorf("the stored row was changed by a refused update")
		}

		// Paste import: whatever the adapter answers is judged the same way.
		pasted := strings.ReplaceAll(js, "alice.example.test", "paste.example.test")
		e.adaptResponse = `{"result":{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[` + pasted + `]}}}}}}`
		before := rawRouteCount(t, e)
		rec = e.do(t, "alice", http.MethodPost, "/caddyfile-import", url.Values{"caddyfile": {"paste.example.test {\n\treverse_proxy 10.0.0.5:80\n}"}})
		if n := rawRouteCount(t, e); n != before {
			t.Errorf("paste import stored the route (%d -> %d rows)", before, n)
		} else if !strings.Contains(rec.Body.String(), "adapts to routes a non-admin may not have") {
			// The paste is judged by what it adapted to (tenant_adapt_guard.go).
			t.Errorf("paste import: refused, but not by the route rules: %s", excerpt(rec.Body.String(), "Not allowed"))
		}
		if proxies, _ := models.ListProxyHosts(e.db, 1, 0, true, nil); len(proxies) != 0 {
			t.Errorf("paste import made %d proxy host(s) from the route", len(proxies))
		}
	}
}

// What a non-admin may still save: canonical field names, header names in
// any case.
func TestTenantSavePathsAcceptCanonicalFieldNames(t *testing.T) {
	e := newSecEnv(t)
	rec := e.do(t, "alice", http.MethodPost, "/raw-routes", url.Values{"label": {"ok"}, "json_data": {tenantCanonicalRoute}, "enabled": {"on"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("UI create of an ordinary route: %d %s", rec.Code, excerpt(rec.Body.String(), "rror"))
	}
	other := strings.ReplaceAll(tenantCanonicalRoute, "alice.example.test", "alice2.example.test")
	rec = e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "ok2", "json_data": other, "enabled": true})
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("REST create of an ordinary route: %d %s", rec.Code, rec.Body.String())
	}
}

// The administrator's routes are not held to the rule.
func TestAdminRoutesKeepAnySpelling(t *testing.T) {
	e := newSecEnv(t)
	rec := e.do(t, "admin", http.MethodPost, "/raw-routes", url.Values{"label": {"adm"}, "json_data": {tenantHarmlessFoldedRoute}, "enabled": {"on"}})
	if rec.Code != http.StatusSeeOther {
		t.Errorf("admin: %d %s", rec.Code, excerpt(rec.Body.String(), "rror"))
	}
	out := e.s.buildMergedRoutes(nil, nil, []models.RawRoute{{Label: "adm", JSONData: tenantHarmlessFoldedRoute, Enabled: true}})
	if b, _ := json.Marshal(out); !bytes.Contains(b, []byte(`"Upstreams"`)) {
		t.Errorf("an admin-owned route was altered or dropped: %s", b)
	}
}

// A row stored before the rule (or by any path that missed it) is not
// deployed: not on srv0, not on its own listener, not as a redirect's
// Advanced JSON.
func TestStoredTenantRowsWithCaseFoldedFieldNamesAreNotDeployed(t *testing.T) {
	e := newSecEnv(t)
	alice := ownerNull(e.ids["alice"])
	deployed := func(raws []models.RawRoute, redirs []models.RedirectionHost) string {
		b, _ := json.Marshal(e.s.buildMergedRoutes(nil, redirs, raws))
		l, _ := json.Marshal(e.s.buildRawListenServers(raws))
		return string(b) + string(l)
	}

	// Control: the same route spelt as Caddy spells it is deployed.
	if out := deployed([]models.RawRoute{{Label: "c", JSONData: tenantCanonicalRoute, Enabled: true, OwnerID: alice}}, nil); !strings.Contains(out, "alice.example.test") {
		t.Fatalf("control: an allowed tenant route was not deployed: %s", out)
	}
	for _, js := range []string{tenantBypassRoute, tenantHarmlessFoldedRoute} {
		out := deployed([]models.RawRoute{
			{Label: "srv0", JSONData: js, Enabled: true, OwnerID: alice},
			{Label: "listen", JSONData: js, Enabled: true, OwnerID: alice, Listen: ":8443"},
		}, nil)
		if strings.Contains(out, "alice.example.test") || strings.Contains(out, "Upstreams") {
			t.Errorf("a stored tenant route with a case-folded field name was deployed: %s", out)
		}
	}
	rd := models.RedirectionHost{Domains: "r.example.test", ForwardScheme: "https", ForwardDomain: "b.example.test", ForwardHTTPCode: 301, Enabled: true, OwnerID: alice,
		AdvancedConfig: `[{"handler":"reverse_proxy","Upstreams":[{"dial":"127.0.0.1:2019"}]}]`}
	if out := deployed(nil, []models.RedirectionHost{rd}); strings.Contains(out, "r.example.test") || strings.Contains(out, "2019") {
		t.Errorf("a stored tenant redirect with case-folded Advanced JSON was deployed: %s", out)
	}
	if msg := e.s.validateRedirectionForUser(&models.User{ID: e.ids["alice"], Role: models.RoleUser}, &rd); !strings.Contains(msg, "JSON field name") {
		t.Errorf("redirect save: %q", msg)
	}
}

// The check of what a non-admin's Caddyfile adapted to judges its routes
// by the same rule (Caddy's adapter writes canonical names; this holds
// whatever it writes).
func TestTenantAdaptedConfigRefusesCaseFoldedFieldNames(t *testing.T) {
	e := newSecEnv(t)
	var cfg map[string]any
	if err := json.Unmarshal([]byte(`{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[`+tenantHarmlessFoldedRoute+`]}}}}}`), &cfg); err != nil {
		t.Fatal(err)
	}
	if why := e.s.tenantAdaptedConfigProblem(cfg, map[string]bool{"alice.example.test": true}, nil); why == "" {
		t.Errorf("an adapted config with a case-folded field name was allowed")
	}
}

// What Caddy v2.11.9's Caddyfile adapter writes for a wide range of
// directives (testdata/t1004: the Caddyfile and `caddy adapt` of it, with
// the CaddyUI image's plugins) passes the rule: its header, variable,
// environment and zone names all sit in data maps.
func TestCaddyAdaptedRoutesPassTheKeyRule(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "t1004", "adapted.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []any `json:"routes"`
					Errors struct {
						Routes []any `json:"routes"`
					} `json:"errors"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	n := 0
	for name, srv := range cfg.Apps.HTTP.Servers {
		for _, r := range append(srv.Routes, srv.Errors.Routes...) {
			n++
			if why := tenantJSONKeyProblem(r); why != "" {
				t.Errorf("server %s: an adapted route is refused: %s", name, why)
			}
		}
	}
	if n == 0 {
		t.Fatal("no routes in the fixture")
	}
	// And the fixture does hold data keys the rule must leave alone.
	for _, k := range []string{`"User-Agent"`, `"X-Accel-Redirect"`, `"SERVER_SOFTWARE"`, `"Zone_A"`, `"Service.Name"`, `"MyVar"`, `"Remote-User"`} {
		if !bytes.Contains(b, []byte(k)) {
			t.Errorf("fixture lacks %s", k)
		}
	}
}
