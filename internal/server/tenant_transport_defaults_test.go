// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
)

// T-1124: at sync, every reverse_proxy of a non-admin's route gets a 1 MiB
// response header limit (Go's is 10 MiB when unset) and a response header
// timeout; a larger limit is lowered; other transports are left alone.
func TestApplyTenantTransportDefaults(t *testing.T) {
	const H = `"max_response_header_size":1048576`
	const T = `"response_header_timeout":"2m"`
	rp := func(extra string) string {
		return `{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}]` + extra + `}]}`
	}
	for _, c := range []struct {
		name, route   string
		want, notWant []string
		clamped       bool
	}{
		{"no transport", rp(``), []string{`"protocol":"http"`, H, T}, nil, false},
		{"http, unset", rp(`,"transport":{"protocol":"http"}`), []string{H, T}, nil, false},
		{"http, 0", rp(`,"transport":{"protocol":"http","max_response_header_size":0}`), []string{H}, nil, false},
		{"guarded", rp(`,"transport":{"protocol":"caddyui_guarded"}`), []string{`"protocol":"caddyui_guarded"`, H, T}, nil, false},
		{"smaller limit kept", rp(`,"transport":{"protocol":"http","max_response_header_size":65536}`), []string{`"max_response_header_size":65536`}, []string{H}, false},
		{"limit kept", rp(`,"transport":{"protocol":"http","max_response_header_size":1048576}`), []string{H}, nil, false},
		{"10 MiB lowered", rp(`,"transport":{"protocol":"http","max_response_header_size":10485760}`), []string{H}, []string{"10485760"}, true},
		{"1 GiB lowered", rp(`,"transport":{"protocol":"http","max_response_header_size":1073741824}`), []string{H}, []string{"1073741824"}, true},
		{"own timeout kept", rp(`,"transport":{"protocol":"http","response_header_timeout":"30s"}`), []string{`"response_header_timeout":"30s"`, H}, []string{T}, false},
		{"nested handle_response", rp(`,"handle_response":[{"routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}],"transport":{"protocol":"http","max_response_header_size":20000000}}]}]}]`),
			[]string{H}, []string{"20000000"}, true},
		// False-positive controls: left for the other checks.
		{"fastcgi untouched", rp(`,"transport":{"protocol":"fastcgi"}`), []string{`{"protocol":"fastcgi"}`}, []string{H, T}, false},
		{"not a number untouched", rp(`,"transport":{"protocol":"http","max_response_header_size":"10MB"}`), []string{`"max_response_header_size":"10MB"`}, nil, false},
		{"unreadable transport untouched", rp(`,"transport":"http"`), []string{`"transport":"http"`}, []string{H}, false},
		{"no reverse_proxy", `{"handle":[{"handler":"static_response","body":"x"}]}`, nil, []string{H, T}, false},
	} {
		var v any
		if err := json.Unmarshal([]byte(c.route), &v); err != nil {
			t.Fatal(err)
		}
		clamped := applyTenantTransportDefaults(v)
		b, _ := json.Marshal(v)
		for _, w := range c.want {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s: no %s in %s", c.name, w, b)
			}
		}
		for _, w := range c.notWant {
			if strings.Contains(string(b), w) {
				t.Errorf("%s: %s in %s", c.name, w, b)
			}
		}
		if clamped != c.clamped {
			t.Errorf("%s: clamped=%v, want %v", c.name, clamped, c.clamped)
		}
	}
}

// The sync applies it to a non-admin's route and passes it on to Caddy,
// and leaves an administrator's route alone.
func TestTenantTransportDefaultsAtSync(t *testing.T) {
	e := newSecEnv(t)
	route := func() any { return mustJSON(t, bufRoute(``)) }
	out, ok, state, _ := e.s.sanitizeTenantRouteState(e.s.newTenantGuard(false), sql.NullInt64{Int64: e.ids["alice"], Valid: true}, "x", route())
	b, _ := json.Marshal(out)
	if !ok || state != "" || !strings.Contains(string(b), `"max_response_header_size":1048576`) || !strings.Contains(string(b), `"response_header_timeout":"2m"`) {
		t.Errorf("alice's route: ok=%v state=%q %s", ok, state, b)
	}
	out, ok, state, _ = e.s.sanitizeTenantRouteState(e.s.newTenantGuard(false), sql.NullInt64{Int64: e.ids["admin"], Valid: true}, "x", route())
	b, _ = json.Marshal(out)
	if !ok || state != "" || strings.Contains(string(b), "max_response_header_size") || strings.Contains(string(b), "response_header_timeout") {
		t.Errorf("the administrator's route was changed: ok=%v state=%q %s", ok, state, b)
	}
	if msg, ok := caddyValidateRoutes(t, []any{out}); ok && msg != "" {
		t.Errorf("caddy validate: %s", msg)
	}
}
