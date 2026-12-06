// SPDX-License-Identifier: Apache-2.0

package server

import (
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1137: the administrator's save-time host-name check also reads host()
// in an expression matcher and the named matchers of a proxy host's
// Advanced config, so a name Caddy refuses is caught when Caddy cannot be
// reached for the save preview.
func TestAdminCELHostProblem(t *testing.T) {
	for _, c := range []struct{ expr, want string }{
		{`host('xn--zz.example.test')`, "not a valid internationalised"},
		{`host('a.example.test', 'A.example.test')`, "listed twice"},
		{`path('/x') && !host('xn--zz.example.test')`, "not a valid internationalised"},
		{`{http.request.uri.path} == '/' || host('bücher.example.test', 'xn--bcher-kva.example.test')`, "listed twice"},
		// accepted or left to Caddy
		{`host('a.example.test', 'b.example.test')`, ""},
		{`host('a.example.test') && host('a.example.test')`, ""}, // two matchers
		{`host(ph(req, 'x'))`, ""},
		{`not ( valid`, ""},
		{`'xn--zz.example.test' == 'x'`, ""},
	} {
		got := adminCELHostProblem(c.expr)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.expr, got, c.want)
		}
	}
}

func TestAdminRawRouteExpressionHostRefused(t *testing.T) {
	for _, c := range []struct{ json, want string }{
		{`{"match":[{"expression":"host('xn--zz.example.test')"}],"handle":[{"handler":"static_response"}]}`, "not a valid internationalised"},
		{`{"match":[{"expression":{"expr":"host('a.test','A.test')","name":"x"}}]}`, "listed twice"},
		{`{"match":[{"not":[{"expression":"host('xn--zz.test')"}]}]}`, "not a valid internationalised"},
		{`{"handle":[{"handler":"subroute","routes":[{"match":[{"expression":"host('xn--zz.test')"}]}]}]}`, "not a valid internationalised"},
		{`{"match":[{"expression":"host('ok.test')"}]}`, ""},
	} {
		got := adminRawRouteHostProblem(c.json)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.json, got, c.want)
		}
	}
}

func TestAdminAdvancedConfigHostRefusedOnSave(t *testing.T) {
	e := newSecEnv(t)
	admin, _ := models.GetUserByID(e.db, e.ids["admin"])
	for _, c := range []struct{ adv, want string }{
		{"@m host xn--zz.example.test\nrespond @m 404", "not a valid internationalised"},
		{"@m {\n\thost a.example.test\n\thost A.example.test\n}\nrespond @m 404", "listed twice"},
		{"@m {\n\tpath /x\n\tnot {\n\t\thost xn--zz.test\n\t}\n}", "not a valid internationalised"},
		{"@m {\n\tnot host b.test B.test\n}", "listed twice"},
		{"@m expression host('xn--zz.test')", "not a valid internationalised"},
		{"@m `host('a.test', 'A.test')`", "listed twice"},
		{"handle /api/* {\n\t@m host xn--zz.test\n\trespond @m 403\n}", "not a valid internationalised"},
		// accepted
		{"@m host a.test b.test\n@n host a.test\nrespond @m 404", ""},
		{"@m {\n\thost a.test\n\tnot host a.test\n}", ""},
		{"header X-Host xn--zz.test", ""}, // not a matcher
		{"", ""},
	} {
		p := &models.ProxyHost{Domains: "site.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.9", ForwardPort: 80, Enabled: true, AdvancedConfig: c.adv}
		got := e.s.validateProxyUpstreamsForUser(admin, p)
		if c.want == "" && got != "" {
			t.Errorf("%q: refused: %s", c.adv, got)
		}
		if c.want != "" && (!strings.Contains(got, c.want) || !strings.HasPrefix(got, "Advanced config: ")) {
			t.Errorf("%q: %q, want a refusal saying %q", c.adv, got, c.want)
		}
	}
}
