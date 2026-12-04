// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-0981 review follow-ups to T-0980.

// reverseProxyHandler returns the reverse_proxy handler of a built route.
func reverseProxyHandler(t *testing.T, route any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(route)
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	rp := findReverseProxy(v)
	if rp == nil {
		t.Fatalf("no reverse_proxy handler in %s", b)
	}
	return rp
}

func TestBufferFullResponseIsNeverUnlimited(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*models.ProxyHost)
		want any
	}{
		{"buffer, no max size", func(p *models.ProxyHost) { p.BufferResponses = true }, float64(16 << 20)},
		{"buffer, max 64 KB", func(p *models.ProxyHost) { p.BufferResponses = true; p.MaxBufferSizeKB = 64 }, float64(64 * 1024)},
		{"response buffers KB wins", func(p *models.ProxyHost) { p.BufferResponses = true; p.ResponseBuffersKB = 8 }, float64(8 * 1024)},
		{"off", func(p *models.ProxyHost) {}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := routeFieldHost("http", "")
			tc.set(&p)
			got := reverseProxyHandler(t, BuildProxyRoute(p, nil))["response_buffers"]
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("response_buffers = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTrustedProxiesExpandedAndFiltered(t *testing.T) {
	p := routeFieldHost("http", "")
	p.TrustedProxies = "private_ranges, 203.0.113.9\nbogus 10.1.0.0/16 999.1.1.1/8"
	got := reverseProxyHandler(t, BuildProxyRoute(p, nil))["trusted_proxies"]
	want := []any{}
	for _, r := range append(append([]string{}, caddyPrivateRanges...), "203.0.113.9", "10.1.0.0/16") {
		want = append(want, r)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("trusted_proxies = %v, want %v", got, want)
	}
	p.TrustedProxies = "bogus, also-bogus"
	if v, ok := reverseProxyHandler(t, BuildProxyRoute(p, nil))["trusted_proxies"]; ok {
		t.Fatalf("only invalid entries: trusted_proxies should be absent, got %v", v)
	}
	for e, ok := range map[string]bool{"private_ranges": true, "10.0.0.0/8": true, "127.0.0.1/8": true, "::1": true, "fd00::/8": true,
		"203.0.113.9": true, "bogus": false, "10.0.0.0/33": false, "": false, "10.0.0.1/": false} {
		if TrustedProxyEntryOK(e) != ok {
			t.Errorf("TrustedProxyEntryOK(%q) = %v, want %v", e, !ok, ok)
		}
	}
}

// Every listed regexp field reaches the route when valid and is left out when
// it does not compile; and the list names every string field the route
// builder compiles as a regexp, checked by the field name.
func TestRouteRegexpFieldsReachRouteAndInvalidOnesAreLeftOut(t *testing.T) {
	const valid, invalid = `^cui-[a-z]{2,3}$`, `cui-(unclosed`
	fields := RouteRegexpFields(&models.ProxyHost{})
	if len(fields) == 0 {
		t.Fatal("no regexp fields listed")
	}
	typ := reflect.TypeOf(models.ProxyHost{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type.Kind() != reflect.String || !strings.HasSuffix(f.Name, "Regexp") {
			continue
		}
		listed := false
		for _, rf := range fields {
			listed = listed || rf.Field == f.Name
		}
		if !listed {
			t.Errorf("%s ends in Regexp but is not in RouteRegexpFields (the form won't check it on save)", f.Name)
		}
	}
	for _, rf := range fields {
		for _, tc := range []struct {
			value string
			in    bool
		}{{valid, true}, {invalid, false}} {
			p := routeFieldHost("http", rf.Field) // applies routeFieldNeeds (e.g. compression on)
			reflect.ValueOf(&p).Elem().FieldByName(rf.Field).SetString(tc.value)
			b, _ := json.Marshal(BuildProxyRoute(p, nil))
			want, _ := json.Marshal(tc.value)
			if got := strings.Contains(string(b), string(want)); got != tc.in {
				t.Errorf("%s=%q: in route = %v, want %v\n%s", rf.Field, tc.value, got, tc.in, b)
			}
		}
	}
}

func TestBlockQueryRegexpIsVarsRegexpNotCEL(t *testing.T) {
	p := routeFieldHost("http", "")
	p.BlockQueryParamRegexp = `token={http.request.host}`
	b, _ := json.Marshal(BuildProxyRoute(p, nil))
	if strings.Contains(string(b), `"expression"`) {
		t.Fatalf("query regexp still written as CEL: %s", b)
	}
	if !strings.Contains(string(b), `"vars_regexp":{"{http.request.uri.query}":{"pattern":"token={http.request.host}"}}`) {
		t.Fatalf("no vars_regexp on the query string: %s", b)
	}
}

func TestExportWritesRandomChoose(t *testing.T) {
	p := routeFieldHost("http", "")
	p.ExtraUpstreams = `["127.0.0.1:8081"]`
	p.LBPolicy = "random_choice"
	p.LBRandomChooseCount = 3
	out := RenderProxyHostCaddyfile(p)
	if !strings.Contains(out, "lb_policy random_choose 3") || strings.Contains(out, "random_choice") {
		t.Fatalf("export should write lb_policy random_choose 3:\n%s", out)
	}
	bin := lookCaddy(t)
	if bin == "" {
		return
	}
	exported := findReverseProxy(adaptText(t, bin, out))
	live := findReverseProxy(liveProxyRoute(t, bin, p))
	lb := func(rp map[string]any) any {
		l, _ := rp["load_balancing"].(map[string]any)
		return normaliseJSON(t, l["selection_policy"])
	}
	if got, want := lb(exported), lb(live); !reflect.DeepEqual(got, want) {
		t.Fatalf("selection_policy: export %v, live %v", got, want)
	}
}

func TestHeaderReplaceAndURLRewriteRegexps(t *testing.T) {
	p := routeFieldHost("http", "")
	p.ReqHeaderReplace = "X-A|bad(|x\nX-B|^v[0-9]+|w\nX-C|{http.request.host}(|y"
	p.URLRewrites = `[{"type":"regex","from":"^/old/(.*)$","to":"/new/$1"},{"type":"regex","from":"bad(","to":"/x"}]`
	b, _ := json.Marshal(BuildProxyRoute(p, nil))
	js := string(b)
	for _, want := range []string{`"search_regexp":"^v[0-9]+"`, `"search_regexp":"{http.request.host}("`,
		`"path_regexp":[{"find":"^/old/(.*)$","replace":"/new/$1"}]`} {
		if !strings.Contains(js, want) {
			t.Errorf("route lacks %s", want)
		}
	}
	for _, bad := range []string{`"bad("`, `"uri":{`} {
		if strings.Contains(js, bad) {
			t.Errorf("route still carries %s: %s", bad, js)
		}
	}
	if HeaderReplacePatternError("{http.request.host}(") != nil || HeaderReplacePatternError("bad(") == nil || HeaderReplacePatternError("{}(") == nil {
		t.Error("HeaderReplacePatternError disagrees with Caddy's containsPlaceholders rule")
	}
}

var (
	imageCaddyOnce sync.Once
	imageCaddyBin  string
	imageCaddyWhy  string
)

// imageCaddy returns a caddy binary that has the CaddyUI image's plugins, or
// skips. A stock or distro Caddy on PATH lacks rate_limit/waf/crowdsec and
// would fail the real-Caddy tests for a reason that isn't a regression
// (T-0981 review). Copy /usr/bin/caddy out of applegater/caddyui-caddy.
func imageCaddy(t *testing.T) string {
	t.Helper()
	imageCaddyOnce.Do(func() {
		bin, err := exec.LookPath("caddy")
		if err != nil {
			imageCaddyWhy = "no `caddy` binary on PATH"
			return
		}
		out, err := exec.Command(bin, "list-modules").Output()
		if err != nil {
			imageCaddyWhy = "`caddy list-modules` failed: " + err.Error()
			return
		}
		for _, m := range []string{"http.handlers.rate_limit", "http.handlers.waf", "http.handlers.crowdsec"} {
			if !strings.Contains(string(out), m) {
				imageCaddyWhy = "the caddy on PATH lacks " + m + " (not the CaddyUI image build)"
				return
			}
		}
		imageCaddyBin = bin
	})
	if imageCaddyBin == "" {
		t.Skip("SKIPPED: " + imageCaddyWhy + ", so `caddy validate` did not run — put the CaddyUI image's caddy (docker cp from applegater/caddyui-caddy:/usr/bin/caddy) on PATH to run it")
	}
	return imageCaddyBin
}

// The review's failing inputs, through real Caddy.
func TestReviewInputsValidateInCaddy(t *testing.T) {
	bin := imageCaddy(t)
	p := routeFieldHost("http", "")
	p.BlockQueryParamRegexp = `token={http.request.host}`
	p.TrustedProxies = "private_ranges, 203.0.113.9, bogus"
	p.BufferResponses = true
	p.BlockUARegexp = `bad(`
	p.ReqHeaderReplace = "X-A|bad(|x\nX-B|^v[0-9]+|w\nX-C|{http.request.host}(|y"
	p.RespHeaderReplace = "X-D|bad(|x"
	p.URLRewrites = `[{"type":"regex","from":"^/old/(.*)$","to":"/new/$1"},{"type":"regex","from":"bad(","to":"/x"}]`
	p.HealthCheckURI = "/health"
	p.HealthCheckExpectBody = "bad("
	route := BuildProxyRoute(p, nil)
	cfg := map[string]any{"apps": map[string]any{"http": map[string]any{"servers": map[string]any{
		"s": map[string]any{"listen": []any{":18097"}, "routes": []any{route}}}}}}
	b, _ := json.Marshal(cfg)
	fn := filepath.Join(t.TempDir(), "review.json")
	if err := os.WriteFile(fn, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "validate", "--config", fn).CombinedOutput(); err != nil {
		t.Fatalf("caddy validate failed: %s\n%s", out, b)
	}
}
