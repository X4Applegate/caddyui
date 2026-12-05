// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1091: how much of a request or response body a non-admin's
// reverse_proxy may make Caddy hold in memory.

// bufRoute is a non-admin route with one reverse_proxy and extra fields.
func bufRoute(extra string) string {
	return rpRoute("203.0.113.9:80", extra)
}

func TestTenantBufferRefusals(t *testing.T) {
	e := newSecEnv(t)
	for name, c := range map[string]struct {
		extra  string
		refuse bool
	}{
		"request_buffers -1 (no limit)":  {`,"request_buffers":-1`, true},
		"response_buffers -1 (no limit)": {`,"response_buffers":-1`, true},
		"request_buffers -2":             {`,"request_buffers":-2`, true},
		"request_buffers over 1 MiB":     {`,"request_buffers":1048577`, true},
		"response_buffers 16 MiB":        {`,"response_buffers":16777216`, true},
		"request_buffers not a number":   {`,"request_buffers":"1MB"`, true},
		"request_buffers fraction":       {`,"request_buffers":1.5`, true},
		"nested in a handle_response":    {`,"handle_response":[{"routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}],"request_buffers":-1}]}]}]`, true},
		"request_buffers 1 MiB (limit)":  {`,"request_buffers":1048576`, false},
		"response_buffers 1 MiB (limit)": {`,"response_buffers":1048576`, false},
		"request_buffers 4096":           {`,"request_buffers":4096`, false},
		"request_buffers 0":              {`,"request_buffers":0`, false},
		"none":                           {``, false},
	} {
		why := refused(t, e, bufRoute(c.extra))
		if c.refuse && !strings.Contains(why, "buffers") {
			t.Errorf("%s: %q, want a buffers refusal", name, why)
		}
		if !c.refuse && why != "" {
			t.Errorf("%s: refused: %q", name, why)
		}
	}

	// Saving an Advanced route: alice is refused, the administrator is not.
	js := `{"match":[{"host":["buf.alice.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}],"request_buffers":-1}]}`
	if rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "x", "json_data": js, "enabled": true}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "request_buffers") {
		t.Errorf("alice's Advanced route with request_buffers -1: status %d: %s", rec.Code, rec.Body.String())
	}
	adminJS := strings.ReplaceAll(js, "buf.alice.test", "buf.example.test")
	if rec := e.apiJSON(t, "admin", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "x", "json_data": adminJS, "enabled": true}); rec.Code >= 300 {
		t.Errorf("the administrator's Advanced route with request_buffers -1: status %d: %s", rec.Code, rec.Body.String())
	}
}

// The proxy host form's buffering fields: alice is refused over 16 MB with
// the form's own message; at the limit she may save; an administrator is
// not limited.
func TestTenantProxyBufferFields(t *testing.T) {
	e := newSecEnv(t)
	form := func(domain string, kv ...string) url.Values {
		v := url.Values{"domains": {domain}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.9"}, "forward_port": {"80"}, "enabled": {"on"}}
		for i := 0; i+1 < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	stored := func(domain string) *models.ProxyHost {
		hosts, err := models.ListProxyHosts(e.db, 1, 0, true, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := range hosts {
			if hosts[i].Domains == domain {
				return &hosts[i]
			}
		}
		return nil
	}
	for _, c := range []struct {
		domain string
		kv     []string
	}{
		{"rq.alice.test", []string{"request_buffers_kb", "1025"}},
		{"rs.alice.test", []string{"response_buffers_kb", "1000000"}},
		{"mb.alice.test", []string{"buffer_responses", "on", "max_buffer_size_kb", "20000"}},
		// An int overflow of KB x 1024 would deploy a negative size, which
		// Caddy reads as no limit.
		{"of.alice.test", []string{"request_buffers_kb", "9007199254740993"}},
	} {
		rec := e.do(t, "alice", http.MethodPost, "/proxy-hosts", form(c.domain, c.kv...))
		if !strings.Contains(rec.Body.String(), "at most 1,024 KB") {
			t.Errorf("%s %v: status %d, no clear refusal in the page", c.domain, c.kv, rec.Code)
		}
		if stored(c.domain) != nil {
			t.Errorf("%s %v: stored", c.domain, c.kv)
		}
	}
	// Controls: at the limit, Max buffer size without Buffer full response
	// (not deployed), and Buffer full response with no size (deployed with
	// 1 MiB for a non-admin, 16 MiB for an administrator) are saved.
	for _, c := range []struct {
		domain string
		kv     []string
	}{
		{"ok1.alice.test", []string{"request_buffers_kb", "1024", "response_buffers_kb", "1024"}},
		{"ok2.alice.test", []string{"max_buffer_size_kb", "20000"}},
		{"ok3.alice.test", []string{"buffer_responses", "on"}},
	} {
		e.do(t, "alice", http.MethodPost, "/proxy-hosts", form(c.domain, c.kv...))
		if stored(c.domain) == nil {
			t.Errorf("%s %v: not stored", c.domain, c.kv)
		}
	}
	e.do(t, "admin", http.MethodPost, "/proxy-hosts", form("big.example.test", "request_buffers_kb", "1000000", "response_buffers_kb", "1000000"))
	if p := stored("big.example.test"); p == nil || p.RequestBuffersKB != 1000000 || p.ResponseBuffersKB != 1000000 {
		t.Errorf("the administrator's host with 1000000 KB buffers: %+v", p)
	}
	// The common save check (API, import, clone).
	alice, _ := models.GetUserByID(e.db, e.ids["alice"])
	p := &models.ProxyHost{Domains: "api.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true, RequestBuffersKB: 1025}
	if msg := e.s.validateProxyUpstreamsForUser(alice, p); !strings.Contains(msg, "Request buffering") {
		t.Errorf("save check with 1025 KB: %q", msg)
	}
	admin, _ := models.GetUserByID(e.db, e.ids["admin"])
	if msg := e.s.validateProxyUpstreamsForUser(admin, p); msg != "" {
		t.Errorf("save check for the administrator: %q", msg)
	}
}

// Stored rows are deployed with the limit, not held (the Activity Log notes
// a value an Advanced route set); an administrator's rows keep their values.
func TestTenantBuffersClampedAtSync(t *testing.T) {
	e := newSecEnv(t)
	alice := e.ids["alice"]
	rawID, err := models.CreateRawRoute(e.db, 1, alice, &models.RawRoute{Label: "buf", Enabled: true,
		JSONData: `{"match":[{"host":["raw.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}],"request_buffers":-1,"response_buffers":1000000000,"headers":{"response":{"set":{"X-Probe":["raw-alice"]}}}}]}]}]}`})
	if err != nil {
		t.Fatal(err)
	}
	pid, err := models.CreateProxyHost(e.db, 1, alice, &models.ProxyHost{Domains: "px.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true,
		RequestBuffersKB: 1000000, BufferResponses: true, MaxBufferSizeKB: 1000000})
	if err != nil {
		t.Fatal(err)
	}
	// Buffer full response with no size: 1 MiB for alice, 16 MiB for an
	// administrator.
	bfr, err := models.CreateProxyHost(e.db, 1, alice, &models.ProxyHost{Domains: "bfr.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true, BufferResponses: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateProxyHost(e.db, 1, e.ids["admin"], &models.ProxyHost{Domains: "bfr.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true, BufferResponses: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateRawRoute(e.db, 1, 0, &models.RawRoute{Label: "admin", Enabled: true,
		JSONData: `{"match":[{"host":["raw.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}],"request_buffers":-1,"headers":{"response":{"set":{"X-Probe":["raw-admin"]}}}}]}`}); err != nil {
		t.Fatal(err)
	}
	proxies, redirs, raws, _, _ := e.s.serverResources(1)
	routes := e.s.buildMergedRoutesG(e.s.newTenantGuard(true), proxies, redirs, raws)
	got := map[string][]float64{} // host -> buffer values of its reverse_proxy handlers
	for _, r := range routes {
		b, _ := json.Marshal(r)
		host := ""
		for _, h := range []string{"raw.alice.test", "px.alice.test", "raw.example.test", "bfr.alice.test", "bfr.example.test"} {
			if strings.Contains(string(b), `"`+h+`"`) {
				host = h
			}
		}
		if host == "" {
			continue
		}
		var v any
		_ = json.Unmarshal(b, &v)
		walkHandlers(v, func(h map[string]any) {
			if h["handler"] == "reverse_proxy" {
				for _, k := range tenantBufferFields {
					if n, ok := h[k].(float64); ok {
						got[host] = append(got[host], n)
					}
				}
			}
		})
	}
	for _, host := range []string{"raw.alice.test", "px.alice.test"} {
		if len(got[host]) != 2 {
			t.Errorf("%s: not deployed with both buffers: %v", host, got[host])
		}
		for _, n := range got[host] {
			if n != tenantBufferMaxBytes {
				t.Errorf("%s: deployed with a buffer of %v, want %d", host, n, tenantBufferMaxBytes)
			}
		}
	}
	if len(got["bfr.alice.test"]) != 1 || got["bfr.alice.test"][0] != tenantBufferMaxBytes {
		t.Errorf("alice's Buffer full response with no size: %v, want [%d]", got["bfr.alice.test"], tenantBufferMaxBytes)
	}
	if len(got["bfr.example.test"]) != 1 || got["bfr.example.test"][0] != 16<<20 {
		t.Errorf("the administrator's Buffer full response with no size: %v, want [%d]", got["bfr.example.test"], 16<<20)
	}
	if len(got["raw.example.test"]) != 1 || got["raw.example.test"][0] != -1 {
		t.Errorf("the administrator's route: buffers %v, want [-1] as saved", got["raw.example.test"])
	}
	if msg, ok := caddyValidateRoutes(t, routes); ok && msg != "" {
		t.Errorf("caddy validate of what is deployed: %s", msg)
	}
	// A real sync: deployed, not held, and noted as altered.
	pushed := pushedRequests(t, e)
	if !strings.Contains(pushed, "raw-alice") || !strings.Contains(pushed, "px.alice.test") {
		t.Error("the sync held alice's rows instead of deploying them with the limit")
	}
	acts, _ := models.ListActivity(e.db, 1, 500)
	altered := map[string]bool{}
	for _, a := range acts {
		if a.Action == "tenant_route_skipped" && (a.Target == "raw:"+strconv.FormatInt(rawID, 10) || a.Target == "proxy:"+strconv.FormatInt(pid, 10)) {
			t.Errorf("%s held", a.Target)
		}
		if a.Action == "tenant_route_altered" {
			altered[a.Target] = true
		}
	}
	if k := "raw:" + strconv.FormatInt(rawID, 10); !altered[k] {
		t.Errorf("%s: no tenant_route_altered entry", k)
	}
	// Buffer full response with no size is a setting alice may use: it is
	// deployed with her limit, without a note.
	if k := "proxy:" + strconv.FormatInt(bfr, 10); altered[k] {
		t.Errorf("%s: noted as deployed without some of its settings", k)
	}
	// sanitizeTenantRouteState leaves an administrator's route alone.
	adminRoute := mustJSON(t, bufRoute(`,"request_buffers":-1`))
	out, ok, state, _ := e.s.sanitizeTenantRouteState(e.s.newTenantGuard(false), sql.NullInt64{Int64: e.ids["admin"], Valid: true}, "x", adminRoute)
	if b, _ := json.Marshal(out); !ok || state != "" || !strings.Contains(string(b), `"request_buffers":-1`) {
		t.Errorf("an administrator's route was changed: ok=%v state=%q %s", ok, state, b)
	}
}

// walkHandlers calls fn for every object with a "handler" in v.
func walkHandlers(v any, fn func(map[string]any)) {
	switch t := v.(type) {
	case map[string]any:
		if _, ok := t["handler"].(string); ok {
			fn(t)
		}
		for _, c := range t {
			walkHandlers(c, fn)
		}
	case []any:
		for _, c := range t {
			walkHandlers(c, fn)
		}
	}
}
