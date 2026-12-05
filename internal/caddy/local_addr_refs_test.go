package caddy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// T-1046 review: every transport.local_address in a built route is found,
// at any depth, and left out of a copy without touching the original.
func TestLocalAddrRefsEveryDepth(t *testing.T) {
	const src = `{"match":[{"host":["a.example.test"]}],"handle":[
	 {"handler":"intercept","handle_response":[{"routes":[{"handle":[
	   {"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.9:80"}],"transport":{"protocol":"http","local_address":"intercept.test"}}]}]}]},
	 {"handler":"subroute","routes":[{"handle":[
	   {"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.5:80"}],"transport":{"protocol":"http","local_address":"main.test"},
	    "handle_response":[{"routes":[{"handle":[
	      {"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.6:80"}],"transport":{"protocol":"http","local_address":"hr.test"}}]}]}]}]}],
	  "errors":{"routes":[{"handle":[
	   {"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.7:80"}],"transport":{"protocol":"fastcgi","local_address":"err.test"}}]}]}},
	 {"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.8:80"}],"transport":{"protocol":"caddyui_guarded","local_address":7}},
	 {"handler":"reverse_proxy","upstreams":[{"dial":"10.0.0.8:80"}],"transport":{"protocol":"http","local_address":"own.test"}}]}`
	var route map[string]any
	if err := json.Unmarshal([]byte(src), &route); err != nil {
		t.Fatal(err)
	}
	got := LocalAddrRefs(route)
	want := []LocalAddrRef{
		{Value: "intercept.test", HTTP: true},
		{Value: "main.test", HTTP: true},
		{Value: "hr.test", HTTP: true},
		{Value: "err.test"},
		{NotString: true, HTTP: true},
		// T-1086: the route's own reverse_proxy is the last one at the
		// top of its handler chain, not the first found at any depth.
		{Value: "own.test", HTTP: true, Main: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("refs:\n got %+v\nwant %+v", got, want)
	}

	before, _ := json.Marshal(route)
	out := WithoutLocalAddrs(route, []bool{true, false, true, true, false, true})
	if after, _ := json.Marshal(route); string(after) != string(before) {
		t.Fatal("WithoutLocalAddrs changed the route it was given")
	}
	left := LocalAddrRefs(out)
	if len(left) != 2 || left[0].Value != "main.test" || !left[1].NotString {
		t.Fatalf("left in the copy: %+v", left)
	}
	// Everything else is kept: the nested proxies and their upstreams.
	b, _ := json.Marshal(out)
	for _, s := range []string{`"10.0.0.9:80"`, `"10.0.0.6:80"`, `"10.0.0.7:80"`, `"protocol":"fastcgi"`} {
		if !strings.Contains(string(b), s) {
			t.Fatalf("copy lost %s: %s", s, b)
		}
	}
}

// The route's own reverse_proxy is the one Advanced overrides merge into;
// OverridesSetLocalAddr says when they replace the field's value.
func TestLocalAddrRefsMainAfterMerge(t *testing.T) {
	route := map[string]any{"handle": []any{
		map[string]any{"handler": "headers"},
		map[string]any{"handler": "reverse_proxy", "transport": map[string]any{"protocol": "http", "local_address": "field.test"}},
	}}
	ov := map[string]any{"transport": map[string]any{"protocol": "http", "local_address": "adv.test"}}
	if !OverridesSetLocalAddr(ov) || OverridesSetLocalAddr(map[string]any{"flush_interval": -1}) || OverridesSetLocalAddr(nil) {
		t.Fatal("OverridesSetLocalAddr")
	}
	MergeReverseProxyOverrides(route, ov)
	refs := LocalAddrRefs(route)
	if len(refs) != 1 || !refs[0].Main || refs[0].Value != "adv.test" {
		t.Fatalf("refs = %+v", refs)
	}
}
