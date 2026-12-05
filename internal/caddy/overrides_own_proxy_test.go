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
