// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Found with T-1004 (verified on the real caddyui-caddy image): the http
// transport's older forward_proxy_url setting, and a Host set by a headers
// handler ahead of the reverse_proxy, were not held to the upstream rules.

func TestTenantRouteViolationForwardProxyURLAndHeadersHandlerHost(t *testing.T) {
	e := newSecEnv(t)
	if _, err := models.CreateCaddyServer(e.db, &models.CaddyServer{Name: "edge", AdminURL: "http://10.8.0.2:2019", Type: models.CaddyServerTypeManaged}); err != nil {
		t.Fatal(err)
	}
	hostSet := func(op, host string) string {
		return `{"handler":"headers","request":{"` + op + `":{"Host":["` + host + `"]}}}`
	}
	fpu := func(u string) string {
		return `{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"transport":{"protocol":"http","forward_proxy_url":` + u + `}}`
	}
	bad := map[string]string{
		"forward_proxy_url to loopback":          `{"handle":[` + fpu(`"http://127.0.0.1:2019"`) + `]}`,
		"forward_proxy_url bare address":         `{"handle":[` + fpu(`"127.0.0.1:2019"`) + `]}`,
		"forward_proxy_url to a fleet admin":     `{"handle":[` + fpu(`"http://10.8.0.2:2019"`) + `]}`,
		"forward_proxy_url localhost name":       `{"handle":[` + fpu(`"socks5://localhost:1080"`) + `]}`,
		"forward_proxy_url placeholder":          `{"handle":[` + fpu(`"http://{http.request.header.X-P}"`) + `]}`,
		"forward_proxy_url not a string":         `{"handle":[` + fpu(`{"url":"http://127.0.0.1:2019"}`) + `]}`,
		"headers handler sets Host to the admin": `{"handle":[` + hostSet("set", "localhost:2019") + `,` + fpu(`"http://203.0.113.7:3128"`) + `]}`,
		"headers handler sets Host loopback":     `{"handle":[` + hostSet("set", "127.0.0.1:2019") + `]}`,
		"headers handler adds Host":              `{"handle":[` + hostSet("add", "a.example") + `]}`,
		"headers handler replaces Host":          `{"handle":[{"handler":"headers","request":{"replace":{"host":[{"search":"a","replace":"localhost:2019"}]}}}]}`,
		"headers handler placeholder name":       `{"handle":[{"handler":"headers","request":{"set":{"{http.request.header.X}":["localhost:2019"]}}}]}`,
		"headers handler in a subroute":          `{"handle":[{"handler":"subroute","routes":[{"handle":[` + hostSet("set", "localhost:2019") + `]}]}]}`,
		"the exact chain verified on Caddy":      `{"match":[{"host":["t.example.test"]}],"handle":[` + hostSet("set", "localhost:2019") + `,` + fpu(`"http://127.0.0.1:2019"`) + `]}`,
	}
	for name, js := range bad {
		if why := e.s.tenantRouteViolation(decodeRoute(t, js)); why == "" {
			t.Errorf("%s: allowed: %s", name, js)
		}
	}
	good := map[string]string{
		"public forward proxy":             `{"handle":[` + fpu(`"http://203.0.113.7:3128"`) + `]}`,
		"empty forward_proxy_url":          `{"handle":[` + fpu(`""`) + `]}`,
		"headers handler sets public Host": `{"handle":[` + hostSet("set", "app.example.com") + `]}`,
		"headers handler deletes Host":     `{"handle":[{"handler":"headers","request":{"delete":["Host"]}}]}`,
		"response Host-like header":        `{"handle":[{"handler":"headers","response":{"set":{"Host":["localhost"]}}}]}`,
		"other request headers":            `{"handle":[{"handler":"headers","request":{"set":{"X-Real-IP":["{http.request.remote.host}"]},"add":{"X-A":["1"]}}}]}`,
	}
	for name, js := range good {
		if why := e.s.tenantRouteViolation(decodeRoute(t, js)); why != "" {
			t.Errorf("%s: wrongly refused: %s", name, why)
		}
	}
}

// A non-admin's proxy host custom request header "Host" becomes such a
// headers handler: refused on save; at sync the stored host is served
// without that header operation (T-1004 review).
func TestTenantProxyHostCustomHostHeaderIsHeldToTheUpstreamRules(t *testing.T) {
	e := newSecEnv(t)
	alice := &models.User{ID: e.ids["alice"], Role: models.RoleUser}
	mk := func(host string) models.ProxyHost {
		return models.ProxyHost{
			ID: 9, Domains: "h.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080,
			Enabled: true, OwnerID: ownerNull(e.ids["alice"]), CustomReqHeaders: `{"Host":"` + host + `"}`,
		}
	}
	p := mk("localhost:2019")
	if msg := e.s.validateProxyUpstreamsForUser(alice, &p); msg == "" {
		t.Errorf("save: a custom Host header aimed at the admin API was allowed")
	}
	b, _ := json.Marshal(e.s.buildMergedRoutes([]models.ProxyHost{p}, nil, nil))
	if strings.Contains(string(b), "localhost:2019") || !strings.Contains(string(b), "h.example.test") {
		t.Errorf("sync: want the host without its Host header: %s", b)
	}
	ok := mk("app.example.com")
	if msg := e.s.validateProxyUpstreamsForUser(alice, &ok); msg != "" {
		t.Errorf("save: an ordinary custom Host header was refused: %s", msg)
	}
}
