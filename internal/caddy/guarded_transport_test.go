// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

func roundTrip(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func reverseProxies(v any) []map[string]any {
	var out []map[string]any
	walkReverseProxies(v, func(h map[string]any) { out = append(out, h) })
	return out
}

func TestApplyGuardedTransportProxyRoute(t *testing.T) {
	p := models.ProxyHost{Domains: "a.example.com", ForwardScheme: "https", ForwardHost: "backend.example.com", ForwardPort: 443, UpstreamTimeoutSec: 7, Enabled: true}
	route := roundTrip(t, BuildProxyRoute(p, nil))
	if why := ApplyGuardedTransport(route, []string{"10.9.0.2"}); why != "" {
		t.Fatalf("refused: %s", why)
	}
	rps := reverseProxies(route)
	if len(rps) == 0 {
		t.Fatal("no reverse_proxy in the route")
	}
	for _, h := range rps {
		tr := h["transport"].(map[string]any)
		if tr["protocol"] != GuardedTransportProtocol {
			t.Fatalf("protocol = %v", tr["protocol"])
		}
		if _, ok := tr["tls"]; !ok {
			t.Error("stock transport settings (tls) were lost")
		}
		if tr["dial_timeout"] != "7s" {
			t.Errorf("dial_timeout = %v", tr["dial_timeout"])
		}
		d, _ := tr["deny_cidrs"].([]any)
		if len(d) != 1 || d[0] != "10.9.0.2" {
			t.Errorf("deny_cidrs = %v", tr["deny_cidrs"])
		}
	}
}

func TestApplyGuardedTransportNoTransportAndNested(t *testing.T) {
	route := roundTrip(t, map[string]any{"handle": []any{
		map[string]any{"handler": "subroute", "routes": []any{
			map[string]any{"handle": []any{map[string]any{"handler": "reverse_proxy", "upstreams": []any{map[string]any{"dial": "x:80"}},
				"handle_response": []any{map[string]any{"routes": []any{map[string]any{"handle": []any{
					map[string]any{"handler": "reverse_proxy", "transport": map[string]any{"protocol": GuardedTransportProtocol, "deny_cidrs": []any{}}},
				}}}}},
			}}},
		}},
	}})
	if why := ApplyGuardedTransport(route, nil); why != "" {
		t.Fatalf("refused: %s", why)
	}
	rps := reverseProxies(route)
	if len(rps) != 2 {
		t.Fatalf("found %d reverse_proxy handlers, want 2", len(rps))
	}
	for _, h := range rps {
		tr := h["transport"].(map[string]any)
		if tr["protocol"] != GuardedTransportProtocol {
			t.Errorf("protocol = %v", tr["protocol"])
		}
		if _, ok := tr["deny_cidrs"]; ok {
			t.Error("a tenant-supplied deny_cidrs was kept; CaddyUI's own list (here none) must replace it")
		}
	}
}

func TestApplyGuardedTransportRefusesUnguardable(t *testing.T) {
	cases := map[string]models.ProxyHost{
		"proxy protocol": {ProxyProtocol: "v2"},
		"sni from host":  {ForwardScheme: "https", UpstreamTLSServerNameFromHost: true},
		"http3":          {UpstreamHTTPVersions: "3"},
	}
	for name, p := range cases {
		p.Domains, p.ForwardHost, p.ForwardPort, p.Enabled = "a.example.com", "b.example.com", 443, true
		if p.ForwardScheme == "" {
			p.ForwardScheme = "http"
		}
		route := roundTrip(t, BuildProxyRoute(p, nil))
		if why := ApplyGuardedTransport(route, nil); why == "" {
			t.Errorf("%s: accepted, want a refusal", name)
		}
	}
	other := roundTrip(t, map[string]any{"handle": []any{map[string]any{"handler": "reverse_proxy", "transport": map[string]any{"protocol": "fastcgi"}}}})
	// T-0976 review round 2 (F4): the reason is CaddyUI's fixed sentence,
	// never the route's own transport name.
	if why := ApplyGuardedTransport(other, nil); why != GuardSkipOtherTransport {
		t.Errorf("fastcgi: why=%q, want %q", why, GuardSkipOtherTransport)
	}
	tenant := roundTrip(t, map[string]any{"handle": []any{map[string]any{"handler": "reverse_proxy", "transport": map[string]any{"protocol": "sign in again at https://evil.example"}}}})
	if why := ApplyGuardedTransport(tenant, nil); why != GuardSkipOtherTransport || strings.Contains(why, "evil") {
		t.Errorf("tenant-written transport: why=%q", why)
	}
	for _, r := range GuardSkipReasons {
		if r == "" || strings.ContainsAny(r, "%{") {
			t.Errorf("reason %q is not a fixed sentence", r)
		}
	}
}

func TestHasGuardedTransportModule(t *testing.T) {
	for _, c := range []struct {
		name           string
		status         int
		body           string
		present, known bool
	}{
		{"module present", 200, `{"apps":{}}`, true, true},
		{"stock caddy", 400, `{"error":"adapting config using caddyfile: parsing caddyfile tokens for 'reverse_proxy': getting module named 'http.reverse_proxy.transport.caddyui_guarded': module not registered: http.reverse_proxy.transport.caddyui_guarded, at Caddyfile:3"}`, false, true},
		{"caddy broken", 500, `{"error":"something else"}`, false, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/adapt" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		}))
		present, known := New(srv.URL, "", "").HasGuardedTransportModule()
		srv.Close()
		if present != c.present || known != c.known {
			t.Errorf("%s: present=%v known=%v, want %v %v", c.name, present, known, c.present, c.known)
		}
	}
	if p, k := (*Client)(nil).HasGuardedTransportModule(); p || k {
		t.Error("nil client")
	}
}

func TestApplyGuardedTransportOwnerLimit(t *testing.T) {
	mk := func() map[string]any {
		return map[string]any{"handle": []any{map[string]any{
			"handler": "reverse_proxy",
			"transport": map[string]any{
				"protocol": GuardedTransportProtocol, "owner_key": "user:999", "max_inflight": 100000.0,
			},
		}}}
	}
	tr := func(r map[string]any) map[string]any {
		return r["handle"].([]any)[0].(map[string]any)["transport"].(map[string]any)
	}
	r := mk()
	if why := ApplyGuardedTransportOpts(r, GuardOptions{OwnerKey: "user:7", MaxInflight: 128}); why != "" {
		t.Fatal(why)
	}
	if got := tr(r); got["owner_key"] != "user:7" || got["max_inflight"] != 128 {
		t.Fatalf("tenant values survived: %v", got)
	}
	r = mk()
	if why := ApplyGuardedTransport(r, nil); why != "" {
		t.Fatal(why)
	}
	if got := tr(r); got["owner_key"] != nil || got["max_inflight"] != nil {
		t.Fatalf("unset options left tenant values: %v", got)
	}
	r = mk()
	if n := StripGuardedTransport(r); n != 1 {
		t.Fatalf("strip: %d", n)
	}
	if got := tr(r); got["owner_key"] != nil || got["max_inflight"] != nil || got["protocol"] != "http" {
		t.Fatalf("strip left guarded-only fields: %v", got)
	}
}
