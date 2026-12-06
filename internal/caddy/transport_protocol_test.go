package caddy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// caddyValidateRoute runs `caddy validate` on a config holding route, and
// returns Caddy's last output line when it refuses it ("" when it loads).
func caddyValidateRoute(t *testing.T, bin, name string, route map[string]any) string {
	t.Helper()
	cfg := map[string]any{"apps": map[string]any{"http": map[string]any{"servers": map[string]any{
		"s": map[string]any{"listen": []any{"127.0.0.1:18097"}, "routes": []any{route}}}}}}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	fn := filepath.Join(t.TempDir(), name+".json")
	if err := os.WriteFile(fn, b, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "validate", "--config", fn).CombinedOutput()
	if err == nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return lines[len(lines)-1]
}

// t1082Host generates an http transport full of http-only keys.
func t1082Host() models.ProxyHost {
	return models.ProxyHost{Domains: "fcgi.example.test", ForwardScheme: "https", ForwardHost: "127.0.0.1", ForwardPort: 9000, Enabled: true,
		UpstreamSNI: "inner.example.test", KeepaliveDisabled: true, UpstreamHTTPVersions: "1.1", UpstreamTimeoutSec: 7,
		UpstreamMaxRespHeaderKB: 16, DisableUpstreamCompression: true}
}

// T-1082: a transport of another protocol from Advanced config replaces the
// generated http transport whole; merged into it (as up to v2.69.4), the
// generated http-only keys make Caddy refuse the whole config.
func TestAdvancedTransportProtocolReplacesGenerated(t *testing.T) {
	fcgi := map[string]any{"protocol": "fastcgi", "root": "/srv/www", "split_path": []any{".php"}}
	overrides := map[string]any{"handler": "reverse_proxy", "transport": fcgi, "flush_interval": -1}

	route := BuildProxyRoute(t1082Host(), nil)
	gen, _ := findReverseProxyHandler(route)["transport"].(map[string]any)
	for _, k := range []string{"tls", "keep_alive", "versions", "max_response_header_size", "compression"} {
		if _, ok := gen[k]; !ok {
			t.Fatalf("fixture: generated transport has no %s: %v", k, gen)
		}
	}
	if !MergeReverseProxyOverrides(route, overrides) {
		t.Fatal("not merged")
	}
	rp := findReverseProxyHandler(route)
	if !reflect.DeepEqual(rp["transport"], fcgi) {
		t.Fatalf("transport = %v, want the Advanced fastcgi transport as given", rp["transport"])
	}
	if rp["flush_interval"] != -1 {
		t.Fatal("the rest of the block was not merged")
	}
	// The route holds a copy: the cached Advanced output is never changed.
	rp["transport"].(map[string]any)["root"] = "/changed"
	if fcgi["root"] != "/srv/www" {
		t.Fatal("the overrides' transport is shared with the route")
	}
	rp["transport"].(map[string]any)["root"] = "/srv/www"

	// The same protocol still merges key by key.
	same := BuildProxyRoute(t1082Host(), nil)
	MergeReverseProxyOverrides(same, map[string]any{"transport": map[string]any{"protocol": "http", "read_timeout": 30000000000}})
	tr := findReverseProxyHandler(same)["transport"].(map[string]any)
	if tr["read_timeout"] != 30000000000 || tr["tls"] == nil || tr["keep_alive"] == nil {
		t.Fatalf("http over http did not merge: %v", tr)
	}

	bin := imageCaddy(t)
	if msg := caddyValidateRoute(t, bin, "after", route); msg != "" {
		t.Fatalf("caddy validate refused the replaced transport: %s", msg)
	}
	// Before: the old merge, the Advanced keys over the generated ones.
	before := BuildProxyRoute(t1082Host(), nil)
	brp := findReverseProxyHandler(before)
	brp["transport"] = mergeValue(brp["transport"], fcgi)
	if msg := caddyValidateRoute(t, bin, "before", before); !strings.Contains(msg, "unknown field") {
		t.Fatalf("caddy validate of the merged transport: %q, want an unknown field refusal", msg)
	}
}
