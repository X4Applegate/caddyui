package caddy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1086: the route's own reverse_proxy is the last one at the top of its
// handler chain: with Additional Upstream Rules (subroutes before it), an
// Advanced reverse_proxy block merges into it, and the rules' proxies keep
// their own settings.
func TestMergeIntoOwnProxyWithUpstreamRules(t *testing.T) {
	p := models.ProxyHost{Domains: "rules.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080, Enabled: true,
		UpstreamLocalAddr:       "192.0.2.5",
		AdditionalUpstreamRules: `[{"path":"/push/*","scheme":"https","host":"10.0.0.21","port":7867},{"path":"/app/*","scheme":"http","host":"10.0.0.22","port":23000}]`}
	route := BuildProxyRoute(p, nil)
	own := findReverseProxyHandler(route)
	if own == nil || !reflect.DeepEqual(own["upstreams"], []any{map[string]any{"dial": "10.0.0.5:8080"}}) {
		t.Fatalf("own reverse_proxy = %v", own)
	}
	if !MergeReverseProxyOverrides(route, map[string]any{"flush_interval": -1, "transport": map[string]any{"protocol": "http", "read_timeout": 30000000000}}) {
		t.Fatal("not merged")
	}
	b, _ := json.Marshal(route)
	if n := strings.Count(string(b), `"flush_interval":-1`); n != 1 || own["flush_interval"] != -1 {
		t.Fatalf("flush_interval merged %d times / not into the host's own: %s", n, b)
	}
	refs := LocalAddrRefs(route)
	if len(refs) != 1 || !refs[0].Main || refs[0].Value != "192.0.2.5" {
		t.Fatalf("refs = %+v (the field's value must be the route's own)", refs)
	}
}

// T-1086 round 2: with Forward Auth (a reverse_proxy to the auth service
// before the host's own, at the top or in a subroute when paths skip it)
// and an Advanced config whose handle block proxies to its own upstream,
// the Advanced reverse_proxy block still merges into the host's own proxy
// only.
func TestMergeIntoOwnProxyWithForwardAuthAndAdvancedHandle(t *testing.T) {
	advanced := []any{map[string]any{"handler": "subroute", "routes": []any{map[string]any{
		"match":  []any{map[string]any{"path": []any{"/legacy/*"}}},
		"handle": []any{map[string]any{"handler": "reverse_proxy", "upstreams": []any{map[string]any{"dial": "10.0.0.30:80"}}}},
	}}}}
	for _, skip := range []string{"", "/health"} {
		p := models.ProxyHost{Domains: "fa.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080, Enabled: true,
			ForwardAuthURL: "http://auth.internal:9091/verify", ForwardAuthSkipPaths: skip}
		route := BuildProxyRoute(p, advanced)
		b, _ := json.Marshal(route)
		if !strings.Contains(string(b), `"auth.internal:9091"`) || !strings.Contains(string(b), `"10.0.0.30:80"`) {
			t.Fatalf("fixture (skip %q): no forward auth or Advanced proxy: %s", skip, b)
		}
		if !MergeReverseProxyOverrides(route, map[string]any{"flush_interval": -1}) {
			t.Fatal("not merged")
		}
		own := findReverseProxyHandler(route)
		if !reflect.DeepEqual(own["upstreams"], []any{map[string]any{"dial": "10.0.0.5:8080"}}) || own["flush_interval"] != -1 {
			t.Fatalf("skip %q: merged into %v", skip, own)
		}
		b, _ = json.Marshal(route)
		if n := strings.Count(string(b), `"flush_interval":-1`); n != 1 {
			t.Fatalf("skip %q: flush_interval merged %d times: %s", skip, n, b)
		}
	}
}
