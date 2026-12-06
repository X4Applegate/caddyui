// SPDX-License-Identifier: Apache-2.0

package server

// T-1045: {http.request.body} (and the other body placeholders) copy the
// whole request body into Caddy's memory with no limit; log_append's
// {http.response.body} buffers the whole response. They are admin-only in
// a non-admin's route, at save and at sync.

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// t1045Routes are non-admin routes that read a body placeholder, in each
// place Caddy would expand it.
func t1045Routes() map[string]string {
	route := func(match, handle string) string {
		if match == "" {
			match = `{"host":["t.example.test"]}`
		}
		return `{"match":[` + match + `],"handle":[` + handle + `]}`
	}
	ok := `{"handler":"static_response","body":"ok"}`
	expr := func(e string) string {
		b, _ := json.Marshal(e)
		return route(`{"host":["t.example.test"],"expression":`+string(b)+`}`, ok)
	}
	return map[string]string{
		"expression placeholder":     expr(`{http.request.body} != ''`),
		"expression ph()":            expr(`ph(req, 'http.request.body') != ''`),
		"expression ph() base64":     expr(`ph(req, 'http.request.body_base64').size() > 0`),
		"expression ph() escaped":    expr(`ph(req, 'http.request.\x62ody') != ''`),
		"expression literal escaped": expr(`header({'X': '\x7bhttp.request.body}'})`),
		"expression object form":     route(`{"host":["t.example.test"],"expression":{"expr":"ph(req, 'http.request.body') == 'x'","name":"b"}}`, ok),
		"header matcher value":       route(`{"host":["t.example.test"],"header":{"X":["{http.request.body}"]}}`, ok),
		"vars matcher key":           route(`{"host":["t.example.test"],"vars":{"{http.request.body}":["x"]}}`, ok),
		"not matcher":                route(`{"host":["t.example.test"],"not":[{"expression":"{http.request.body} == 'x'"}]}`, ok),
		"static_response body":       route("", `{"handler":"static_response","body":"{http.request.body}"}`),
		"static_response header":     route("", `{"handler":"static_response","headers":{"X-B":["{http.request.body_base64}"]},"body":"ok"}`),
		"headers handler request":    route("", `{"handler":"headers","request":{"set":{"X-B":["{http.request.body}"]}}},`+ok),
		"headers handler response":   route("", `{"handler":"headers","response":{"set":{"X-B":["{http.request.body}"]}}},`+ok),
		"vars handler":               route("", `{"handler":"vars","b":"{http.request.body}"},`+ok),
		"map source":                 route("", `{"handler":"map","source":"{http.request.body}","destinations":["{b}"],"mappings":[{"input":"x","outputs":["y"]}]},`+ok),
		"rewrite uri":                route("", `{"handler":"rewrite","uri":"/x?b={http.request.body}"},`+ok),
		"error handler":              route("", `{"handler":"error","error":"{http.request.body}","status_code":400}`),
		"log_append request body":    route("", `{"handler":"log_append","key":"b","value":"{http.request.body}"},`+ok),
		"log_append response body":   route("", `{"handler":"log_append","key":"b","value":"{http.response.body}"},`+ok),
		"log_append response base64": route("", `{"handler":"log_append","key":"b","value":"{http.response.body_base64}"},`+ok),
		"spaced and upper case":      route("", `{"handler":"static_response","body":"{ HTTP.Request.Body}"}`),
		"nested subroute":            route("", `{"handler":"subroute","routes":[{"handle":[{"handler":"static_response","body":"{http.request.body}"}]}]}`),
		"handle_response":            route("", `{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.10:80"}],"handle_response":[{"routes":[{"handle":[{"handler":"static_response","body":"{http.request.body}"}]}]}]}`),
		"reverse_proxy header up":    route("", `{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.10:80"}],"headers":{"request":{"set":{"X-B":["{http.request.body}"]}}}}`),
		"subroute errors route":      route("", `{"handler":"subroute","routes":[{"handle":[{"handler":"error","status_code":500}]}],"errors":{"routes":[{"handle":[{"handler":"static_response","body":"{http.request.body}"}]}]}}`),
		"request_body first, still":  route("", `{"handler":"request_body","max_size":1024},{"handler":"static_response","body":"{http.request.body}"}`),
		"response header key":        route("", `{"handler":"headers","response":{"set":{"{http.request.body}":["x"]}}},`+ok),
		"rate_limit key (still)":     route("", `{"handler":"rate_limit","rate_limits":{"z":{"key":"{http.request.body}","window":"1m","max_events":10}}},`+ok),
		"vars handler key (still)":   route("", `{"handler":"vars","{http.request.body_base64}":"x"},`+ok),
	}
}

func TestT1045TenantBodyPlaceholdersRefused(t *testing.T) {
	f := newGuardedFixture(t, true)
	for name, js := range t1045Routes() {
		var v any
		if err := json.Unmarshal([]byte(js), &v); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		why := f.s.tenantRouteViolation(v)
		if why == "" {
			t.Errorf("%s: allowed for a non-admin: %s", name, js)
			continue
		}
		// Two were refused before T-1045, for their own reasons (T-1088).
		if !strings.Contains(why, "body") && !strings.Contains(name, "(still)") {
			t.Errorf("%s: refused for another reason: %s", name, why)
		}
		// At sync, a stored row with it is held (not deployed).
		if _, ok, _, _ := f.s.sanitizeTenantRouteState(f.s.newTenantGuard(false), sql.NullInt64{Int64: f.tenantID, Valid: true}, "x", v); ok {
			t.Errorf("%s: deployed at sync", name)
		}
		// An administrator's route is not restricted.
		if _, ok, _, _ := f.s.sanitizeTenantRouteState(f.s.newTenantGuard(false), sql.NullInt64{Int64: f.adminID, Valid: true}, "x", v); !ok {
			t.Errorf("%s: an administrator's route was held", name)
		}
	}
}

// False-positive controls: other http.* placeholders, and text that only
// mentions a body.
func TestT1045OtherPlaceholdersStillAllowed(t *testing.T) {
	f := newGuardedFixture(t, true)
	ok := `{"handler":"static_response","body":"ok"}`
	for name, js := range map[string]string{
		"uri path":            `{"match":[{"host":["t.example.test"]}],"handle":[{"handler":"static_response","body":"{http.request.uri.path}"}]}`,
		"header named Body":   `{"match":[{"host":["t.example.test"]}],"handle":[{"handler":"headers","response":{"set":{"X-B":["{http.request.header.Body}"]}}},` + ok + `]}`,
		"text without braces": `{"match":[{"host":["t.example.test"]}],"handle":[{"handler":"static_response","body":"see http.request.body in the docs"}]}`,
		"ph() of the uri":     `{"match":[{"host":["t.example.test"],"expression":"ph(req, 'http.request.uri') != ''"}],"handle":[` + ok + `]}`,
		"request_body limit":  `{"match":[{"host":["t.example.test"]}],"handle":[{"handler":"request_body","max_size":1048576},` + ok + `]}`,
		"log_append other":    `{"match":[{"host":["t.example.test"]}],"handle":[{"handler":"log_append","key":"p","value":"{http.request.uri.path}"},` + ok + `]}`,
	} {
		var v any
		if err := json.Unmarshal([]byte(js), &v); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if why := f.s.tenantRouteViolation(v); why != "" {
			t.Errorf("%s: refused: %s", name, why)
		}
	}
}

// Every save path a tenant uses goes through these checks: the Advanced
// route save check (form, REST API) and the proxy host check (custom
// headers); and a stored row is held at sync and recorded.
func TestT1045SavePathsAndSync(t *testing.T) {
	f := newGuardedFixture(t, true)
	tu, au := f.users(t)
	js := `{"match":[{"host":["t.example.test"]}],"handle":[{"handler":"static_response","body":"{http.request.body}"}]}`
	if msg := f.s.validateRawRouteForUser(tu, &models.RawRoute{JSONData: js, Enabled: true}); !strings.Contains(msg, "body") {
		t.Errorf("Advanced route save: %q", msg)
	}
	if msg := f.s.validateRawRouteForUser(au, &models.RawRoute{JSONData: js, Enabled: true}); msg != "" {
		t.Errorf("administrator's save refused: %q", msg)
	}
	body := `{"label":"x","enabled":true,"json_data":` + strconv.Quote(js) + `}`
	rec := httptest.NewRecorder()
	f.s.apiV1CreateRawRoute(rec, rawJSONRequest(t, f, http.MethodPost, body, tu, 0))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "body") {
		t.Errorf("REST create: %d %s", rec.Code, rec.Body.String())
	}
	p := f.host(f.tenantID, "p.example.test", func(p *models.ProxyHost) {
		p.CustomReqHeaders = `{"X-B":"{http.request.body}"}`
	})
	if msg := f.s.validateProxyUpstreamsForUser(tu, &p); !strings.Contains(msg, "body") {
		t.Errorf("proxy host save: %q", msg)
	}

	// Stored before the upgrade: held at sync, the rest deployed.
	addHost(t, f, f.adminID, "admin.example.test")
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateRawRoute(f.conn, f.sid, f.tenantID, &models.RawRoute{Label: "b", JSONData: js, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	ajs := strings.Replace(js, "t.example.test", "a2.example.test", 1)
	if _, err := models.CreateRawRoute(f.conn, f.sid, f.adminID, &models.RawRoute{Label: "a", JSONData: ajs, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.lastLoad, "p.example.test") || strings.Contains(f.lastLoad, `"t.example.test"`) {
		t.Error("a stored non-admin row reading the body was deployed")
	}
	if !strings.Contains(f.lastLoad, "a2.example.test") || !strings.Contains(f.lastLoad, "admin.example.test") {
		t.Error("the administrator's rows were not deployed")
	}
	var n int
	_ = f.conn.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'tenant_route_skipped'`).Scan(&n)
	if n < 2 {
		t.Errorf("tenant_route_skipped entries = %d, want 2", n)
	}
}
