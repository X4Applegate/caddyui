// SPDX-License-Identifier: Apache-2.0

package server

import (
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
		"stream_buffer_size 64 MiB":      {`,"stream_buffer_size":67108864`, true},
		"stream_buffer_size over 64 KiB": {`,"stream_buffer_size":65537`, true},
		"stream_buffer_size -1":          {`,"stream_buffer_size":-1`, true},
		"stream_buffer_size 64 KiB":      {`,"stream_buffer_size":65536`, false},
		"stream_buffer_size 32 KiB":      {`,"stream_buffer_size":32768`, false},
		// Round 2: the transport's connection buffers and header limit.
		"transport read_buffer_size 1 TiB":         {`,"transport":{"protocol":"http","read_buffer_size":1099511627776}`, true},
		"transport write_buffer_size 1 TiB":        {`,"transport":{"protocol":"http","write_buffer_size":1099511627776}`, true},
		"transport read_buffer_size over 64 KiB":   {`,"transport":{"protocol":"http","read_buffer_size":65537}`, true},
		"transport write_buffer_size -1":           {`,"transport":{"protocol":"http","write_buffer_size":-1}`, true},
		"transport read_buffer_size string":        {`,"transport":{"protocol":"http","read_buffer_size":"64KB"}`, true},
		"transport max_response_header_size 1 GiB": {`,"transport":{"protocol":"http","max_response_header_size":1073741824}`, true},
		"transport max_response_header_size over":  {`,"transport":{"protocol":"http","max_response_header_size":1048577}`, true},
		"transport max_response_header 10 MiB":     {`,"transport":{"protocol":"http","max_response_header_size":10485760}`, true}, // T-1124
		"transport max_response_header 1 MiB":      {`,"transport":{"protocol":"http","max_response_header_size":1048576}`, false},
		"transport buffers in a nested subroute":   {`,"handle_response":[{"routes":[{"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}],"transport":{"protocol":"http","read_buffer_size":1099511627776}}]}]}]}]}]`, true},
		"transport with no protocol":               {`,"transport":{"read_buffer_size":1099511627776}`, true},
		"transport read/write 64 KiB (limit)":      {`,"transport":{"protocol":"http","read_buffer_size":65536,"write_buffer_size":65536}`, false},
		"transport buffers 0":                      {`,"transport":{"protocol":"http","read_buffer_size":0,"write_buffer_size":0,"max_response_header_size":0}`, false},
		"transport 4 KiB":                          {`,"transport":{"protocol":"http","read_buffer_size":4096,"write_buffer_size":4096}`, false},
		"none":                                     {``, false},
	} {
		why := refused(t, e, bufRoute(c.extra))
		if c.refuse && !strings.Contains(why, "buffer") && !strings.Contains(why, "max_response_header_size") {
			t.Errorf("%s: %q, want a buffers refusal", name, why)
		}
		if !c.refuse && why != "" {
			t.Errorf("%s: refused: %q", name, why)
		}
	}

	// A case variant of a transport key is refused too, by the rule that
	// field names must be written the way Caddy spells them (T-1004).
	if why := refused(t, e, bufRoute(`,"transport":{"protocol":"http","Read_Buffer_Size":1099511627776}`)); why == "" {
		t.Error("transport Read_Buffer_Size: allowed")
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
	trJS := `{"match":[{"host":["tr.alice.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}],"transport":{"protocol":"http","read_buffer_size":1099511627776}}]}`
	if rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "tr", "json_data": trJS, "enabled": true}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "read_buffer_size") {
		t.Errorf("alice's Advanced route with transport read_buffer_size 1 TiB: status %d: %s", rec.Code, rec.Body.String())
	}
	if rec := e.apiJSON(t, "admin", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "tr", "json_data": strings.ReplaceAll(trJS, "tr.alice.test", "tr.example.test"), "enabled": true}); rec.Code >= 300 {
		t.Errorf("the administrator's Advanced route with transport read_buffer_size 1 TiB: status %d: %s", rec.Code, rec.Body.String())
	}
}

// A proxy host's Advanced config: `reverse_proxy { request_buffers
// unlimited }` (Caddy adapts it to request_buffers -1) and
// `transport http { read_buffer … }` are merged into the host's own
// reverse_proxy. alice is refused on save; a stored one is not deployed.
func TestTenantProxyAdvancedBuffers(t *testing.T) {
	for _, c := range []struct {
		name, text, adapted, want string
		clamped                   bool // T-1124: deployed with 1 MiB and noted, not held
	}{
		{"request_buffers unlimited", "reverse_proxy {\n\trequest_buffers unlimited\n}",
			`[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","request_buffers":-1}]}]}]`, "request_buffers", false},
		{"transport read_buffer 1TiB", "reverse_proxy {\n\ttransport http {\n\t\tread_buffer 1TiB\n\t}\n}",
			`[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","transport":{"protocol":"http","read_buffer_size":1099511627776}}]}]}]`, "read_buffer_size", false},
		{"transport max_response_header 1GiB", "reverse_proxy {\n\ttransport http {\n\t\tmax_response_header 1GiB\n\t}\n}",
			`[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","transport":{"protocol":"http","max_response_header_size":1073741824}}]}]}]`, "max_response_header_size", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newSecEnv(t)
			e.adaptResponse = round3AdaptResponse(c.adapted)
			form := url.Values{"domains": {"adv.alice.test"}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.9"}, "forward_port": {"80"}, "enabled": {"on"}, "advanced_config": {c.text}}
			rec := e.do(t, "alice", http.MethodPost, "/proxy-hosts", form)
			if !strings.Contains(rec.Body.String(), c.want) {
				t.Errorf("alice's save: status %d, no refusal naming %s", rec.Code, c.want)
			}
			if p, _ := models.ListProxyHosts(e.db, 1, 0, true, nil); len(p) != 0 {
				t.Errorf("alice's proxy host was saved")
			}
			// The administrator's is saved.
			form.Set("domains", "adv.example.test")
			e.do(t, "admin", http.MethodPost, "/proxy-hosts", form)
			if p, _ := models.ListProxyHosts(e.db, 1, 0, true, nil); len(p) != 1 {
				t.Errorf("the administrator's proxy host was not saved (%d stored)", len(p))
			}
			// Stored for alice (an older version): not deployed with it.
			id, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &models.ProxyHost{Domains: "stored.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true, AdvancedConfig: c.text})
			if err != nil {
				t.Fatal(err)
			}
			pushed := pushedRequests(t, e)
			// Only alice's route: Caddy's JSON puts "handle" before
			// "match", so it ends at its host; the administrator's
			// adv.example.test (unrestricted) may follow it.
			mine := routeAround(pushed, "stored.alice.test")
			if k := strings.Index(mine, `"stored.alice.test"`); k > 0 {
				mine = mine[:k]
			}
			for _, bad := range []string{`"request_buffers":-1`, `"read_buffer_size":1099511627776`, `"max_response_header_size":1073741824`} {
				if strings.Contains(mine, bad) {
					t.Errorf("alice's stored host was deployed with %s: %s", bad, mine)
				}
			}
			wantAction := "tenant_route_skipped"
			if c.clamped {
				wantAction = "tenant_route_altered"
				if !strings.Contains(mine, `"max_response_header_size":1048576`) {
					t.Error("alice's stored host was not deployed with a 1 MiB response header limit")
				}
			}
			acts, _ := models.ListActivity(e.db, 1, 200)
			noted := false
			for _, a := range acts {
				if a.Target == "proxy:"+strconv.FormatInt(id, 10) && a.Action == wantAction {
					noted = true
				}
			}
			if !noted {
				t.Errorf("alice's stored host: no %s entry", wantAction)
			}
		})
	}
}

// routeAround is the JSON object of the last pushed route naming host (a
// rough cut: from the route's "match" before host to the next route).
func routeAround(pushed, host string) string {
	i := strings.LastIndex(pushed, `"`+host+`"`)
	if i < 0 {
		return ""
	}
	start := strings.LastIndex(pushed[:i], `{"handle"`)
	if j := strings.LastIndex(pushed[:i], `{"match"`); j > start {
		start = j
	}
	if start < 0 {
		start = 0
	}
	end := min(len(pushed), i+4000)
	if k := strings.Index(pushed[i:], `{"match"`); k > 0 {
		end = i + k
	}
	return pushed[start:end]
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
		want   string
	}{
		{"rq.alice.test", []string{"request_buffers_kb", "1025"}, "at most 1,024 KB"},
		{"rs.alice.test", []string{"response_buffers_kb", "1000000"}, "at most 1,024 KB"},
		{"mb.alice.test", []string{"buffer_responses", "on", "max_buffer_size_kb", "20000"}, "at most 1,024 KB"},
		// An int overflow of KB x 1024 would deploy a negative size, which
		// Caddy reads as no limit.
		{"of.alice.test", []string{"request_buffers_kb", "9007199254740993"}, "at most 1,024 KB"},
		// Round 2: the upstream connection's buffers (1 TiB is the
		// review's value) and response header limit.
		{"urb.alice.test", []string{"upstream_read_buffer_size_kb", "1073741824"}, "Upstream Read Buffer: a non-admin account may set at most 64 KB"},
		{"uwb.alice.test", []string{"upstream_write_buffer_size_kb", "65"}, "Upstream Write Buffer: a non-admin account may set at most 64 KB"},
		{"umh.alice.test", []string{"upstream_max_resp_header_kb", "1025"}, "Max Upstream Response Header: a non-admin account may set at most 1,024 KB"}, // T-1124
	} {
		rec := e.do(t, "alice", http.MethodPost, "/proxy-hosts", form(c.domain, c.kv...))
		if !strings.Contains(rec.Body.String(), c.want) {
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
		{"ok4.alice.test", []string{"upstream_read_buffer_size_kb", "64", "upstream_write_buffer_size_kb", "64", "upstream_max_resp_header_kb", "1024"}},
	} {
		e.do(t, "alice", http.MethodPost, "/proxy-hosts", form(c.domain, c.kv...))
		if stored(c.domain) == nil {
			t.Errorf("%s %v: not stored", c.domain, c.kv)
		}
	}
	e.do(t, "admin", http.MethodPost, "/proxy-hosts", form("big.example.test", "request_buffers_kb", "1000000", "response_buffers_kb", "1000000",
		"upstream_read_buffer_size_kb", "1024", "upstream_write_buffer_size_kb", "1024", "upstream_max_resp_header_kb", "20480"))
	if p := stored("big.example.test"); p == nil || p.RequestBuffersKB != 1000000 || p.ResponseBuffersKB != 1000000 ||
		p.UpstreamReadBufferSizeKB != 1024 || p.UpstreamWriteBufferSizeKB != 1024 || p.UpstreamMaxRespHeaderKB != 20480 {
		t.Errorf("the administrator's host with large buffers: %+v", p)
	}
	// The form's own fields say so, for alice only.
	aliceForm := e.do(t, "alice", http.MethodGet, "/proxy-hosts/new", nil).Body.String()
	adminForm := e.do(t, "admin", http.MethodGet, "/proxy-hosts/new", nil).Body.String()
	for _, f := range []string{
		`name="upstream_read_buffer_size_kb" min="0" max="64"`,
		`name="upstream_write_buffer_size_kb" min="0" max="64"`,
		`min="0" max="1024" placeholder="0 = default"`,
		`name="request_buffers_kb" min="0" max="1024"`,
	} {
		if !strings.Contains(aliceForm, f) {
			t.Errorf("alice's form has no %s", f)
		}
		if strings.Contains(adminForm, f) {
			t.Errorf("the administrator's form has %s", f)
		}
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
