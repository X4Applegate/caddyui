// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1091. Stored rows: a proxy host's form fields are deployed with the
// limit (and Buffer full response with no size with it, without a note);
// a row whose Advanced route sets more is held at sync
// (tenant_route_skipped), like any route that breaks a non-admin rule. An
// administrator's rows keep their values.
func TestTenantBuffersAtSync(t *testing.T) {
	e := newSecEnv(t)
	alice := e.ids["alice"]
	held := map[string]int64{}
	for what, extra := range map[string]string{
		"request -1":   `"request_buffers":-1`,
		"response 1GB": `"response_buffers":1000000000`,
		"stream 64MiB": `"stream_buffer_size":67108864`,
		"rbuf 1TiB":    `"transport":{"protocol":"http","read_buffer_size":1099511627776}`,
	} {
		label := strings.ReplaceAll(what, " ", "-")
		id, err := models.CreateRawRoute(e.db, 1, alice, &models.RawRoute{Label: label, Enabled: true,
			JSONData: `{"match":[{"host":["` + strings.ToLower(label) + `.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}],` + extra + `,"headers":{"response":{"set":{"X-Probe":["raw-` + label + `"]}}}}]}]}]}`})
		if err != nil {
			t.Fatal(err)
		}
		held[label] = id
	}
	// T-1124: a header limit over 1 MiB is lowered, not held.
	hdrRaw, err := models.CreateRawRoute(e.db, 1, alice, &models.RawRoute{Label: "hdr", Enabled: true,
		JSONData: `{"match":[{"host":["hdr.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}],"transport":{"protocol":"http","max_response_header_size":1073741824}}]}]}]}`})
	if err != nil {
		t.Fatal(err)
	}
	okRaw, err := models.CreateRawRoute(e.db, 1, alice, &models.RawRoute{Label: "ok", Enabled: true,
		JSONData: `{"match":[{"host":["ok.alice.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}],"request_buffers":1048576,"response_buffers":1048576,"stream_buffer_size":65536,"headers":{"response":{"set":{"X-Probe":["raw-ok"]}}}}]}`})
	if err != nil {
		t.Fatal(err)
	}
	pid, err := models.CreateProxyHost(e.db, 1, alice, &models.ProxyHost{Domains: "px.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true,
		RequestBuffersKB: 1000000, BufferResponses: true, MaxBufferSizeKB: 1000000})
	if err != nil {
		t.Fatal(err)
	}
	// Round 2: the upstream connection fields, stored with the review's
	// 1 TiB (in KB) and a 1 GiB header limit; alone, so proxyForBuild has
	// only them to go on.
	tpid, err := models.CreateProxyHost(e.db, 1, alice, &models.ProxyHost{Domains: "tr.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true,
		UpstreamReadBufferSizeKB: 1073741824, UpstreamWriteBufferSizeKB: 1073741824, UpstreamMaxRespHeaderKB: 1048576})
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
	if _, err := models.CreateProxyHost(e.db, 1, e.ids["admin"], &models.ProxyHost{Domains: "tr.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true,
		UpstreamReadBufferSizeKB: 1048576, UpstreamWriteBufferSizeKB: 1048576, UpstreamMaxRespHeaderKB: 1048576}); err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateRawRoute(e.db, 1, 0, &models.RawRoute{Label: "admin", Enabled: true,
		JSONData: `{"match":[{"host":["raw.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}],"request_buffers":-1,"stream_buffer_size":67108864,"headers":{"response":{"set":{"X-Probe":["raw-admin"]}}}}]}`}); err != nil {
		t.Fatal(err)
	}
	proxies, redirs, raws, _, _ := e.s.serverResources(1)
	routes := e.s.buildMergedRoutesG(e.s.newTenantGuard(true), proxies, redirs, raws)
	got := map[string][]float64{} // host -> buffer values of its reverse_proxy handlers
	for _, r := range routes {
		b, _ := json.Marshal(r)
		host := ""
		for _, h := range []string{"hdr.alice.test", "ok.alice.test", "px.alice.test", "raw.example.test", "bfr.alice.test", "bfr.example.test", "tr.alice.test", "tr.example.test"} {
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
				for _, k := range append(slices.Clone(tenantBufferFields), "stream_buffer_size") {
					if n, ok := h[k].(float64); ok {
						got[host] = append(got[host], n)
					}
				}
				if tr, ok := h["transport"].(map[string]any); ok {
					for _, f := range tenantTransportLimits {
						if n, ok := tr[f.key].(float64); ok {
							got[host] = append(got[host], n)
						}
					}
				}
			}
		})
	}
	// T-1124: every reverse_proxy of alice's is deployed with a 1 MiB
	// response header limit (the last value), the administrator's with none.
	const hdr = float64(tenantMaxResponseHeaderBytes)
	if !slices.Equal(got["hdr.alice.test"], []float64{hdr}) {
		t.Errorf("alice's route with a 1 GiB header limit: %v, want [%v]", got["hdr.alice.test"], hdr)
	}
	if !slices.Equal(got["px.alice.test"], []float64{tenantBufferMaxBytes, tenantBufferMaxBytes, hdr}) {
		t.Errorf("alice's stored proxy host: buffers %v, want both at %d", got["px.alice.test"], tenantBufferMaxBytes)
	}
	if !slices.Equal(got["ok.alice.test"], []float64{tenantBufferMaxBytes, tenantBufferMaxBytes, tenantStreamBufferMaxBytes, hdr}) {
		t.Errorf("alice's route at the limits: %v", got["ok.alice.test"])
	}
	if !slices.Equal(got["bfr.alice.test"], []float64{tenantBufferMaxBytes, hdr}) {
		t.Errorf("alice's Buffer full response with no size: %v, want [%d]", got["bfr.alice.test"], tenantBufferMaxBytes)
	}
	if !slices.Equal(got["bfr.example.test"], []float64{16 << 20}) {
		t.Errorf("the administrator's Buffer full response with no size: %v, want [%d]", got["bfr.example.test"], 16<<20)
	}
	if !slices.Equal(got["tr.alice.test"], []float64{tenantTransportBufferMaxBytes, tenantTransportBufferMaxBytes, tenantMaxResponseHeaderBytes}) {
		t.Errorf("alice's stored upstream connection fields: %v, want [%d %d %d]", got["tr.alice.test"], tenantTransportBufferMaxBytes, tenantTransportBufferMaxBytes, tenantMaxResponseHeaderBytes)
	}
	if !slices.Equal(got["tr.example.test"], []float64{1 << 30, 1 << 30, 1 << 30}) {
		t.Errorf("the administrator's upstream connection fields: %v, want them as saved", got["tr.example.test"])
	}
	if !slices.Equal(got["raw.example.test"], []float64{-1, 67108864}) {
		t.Errorf("the administrator's route: buffers %v, want [-1 67108864] as saved", got["raw.example.test"])
	}
	if msg, ok := caddyValidateRoutes(t, routes); ok && msg != "" {
		t.Errorf("caddy validate of what is deployed: %s", msg)
	}
	// A real sync: the Advanced routes over the limits are held and noted;
	// the rest is deployed as built above.
	pushed := pushedRequests(t, e)
	for label := range held {
		if strings.Contains(pushed, "raw-"+label) {
			t.Errorf("alice's route %s was deployed", label)
		}
	}
	if !strings.Contains(pushed, "raw-ok") || !strings.Contains(pushed, "px.alice.test") || !strings.Contains(pushed, "bfr.alice.test") || !strings.Contains(pushed, "tr.alice.test") {
		t.Error("the sync held alice's rows within the limits")
	}
	acts, _ := models.ListActivity(e.db, 1, 500)
	skipped, altered := map[string]bool{}, map[string]bool{}
	for _, a := range acts {
		switch a.Action {
		case "tenant_route_skipped":
			skipped[a.Target] = true
		case "tenant_route_altered":
			altered[a.Target] = true
		}
	}
	for label, id := range held {
		if !skipped["raw:"+strconv.FormatInt(id, 10)] {
			t.Errorf("%s: no tenant_route_skipped entry", label)
		}
	}
	if !altered["raw:"+strconv.FormatInt(hdrRaw, 10)] || skipped["raw:"+strconv.FormatInt(hdrRaw, 10)] {
		t.Error("alice's route with a 1 GiB header limit: not noted as altered, or held")
	}
	if !strings.Contains(pushed, "hdr.alice.test") {
		t.Error("alice's route with a 1 GiB header limit was not deployed")
	}
	for _, k := range []string{"raw:" + strconv.FormatInt(okRaw, 10), "proxy:" + strconv.FormatInt(pid, 10), "proxy:" + strconv.FormatInt(bfr, 10), "proxy:" + strconv.FormatInt(tpid, 10)} {
		if skipped[k] || altered[k] {
			t.Errorf("%s: held or noted as altered", k)
		}
	}
	// sanitizeTenantRouteState leaves an administrator's route alone.
	adminRoute := mustJSON(t, bufRoute(`,"request_buffers":-1`))
	out, ok, state, _ := e.s.sanitizeTenantRouteState(e.s.newTenantGuard(false), sql.NullInt64{Int64: e.ids["admin"], Valid: true}, "x", adminRoute)
	if b, _ := json.Marshal(out); !ok || state != "" || !strings.Contains(string(b), `"request_buffers":-1`) {
		t.Errorf("an administrator's route was changed: ok=%v state=%q %s", ok, state, b)
	}
}

// T-1091: intercept keeps whole responses in memory with no limit, so it is
// admin-only. reverse_proxy's own handle_response streams and stays
// allowed.
func TestTenantInterceptAdminOnly(t *testing.T) {
	e := newSecEnv(t)
	icpt := `{"match":[{"host":["i.alice.test"]}],"handle":[{"handler":"intercept","handle_response":[{"match":{"status_code":[404]},"routes":[{"handle":[{"handler":"static_response","body":"nf"}]}]}]},{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}]}]}`
	if why := refused(t, e, icpt); !strings.Contains(why, `"intercept"`) {
		t.Errorf("intercept: %q, want refused", why)
	}
	nested := `{"match":[{"host":["n.alice.test"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"intercept","handle_response":[{"routes":[{"handle":[{"handler":"static_response"}]}]}]}]}]}]}`
	if why := refused(t, e, nested); !strings.Contains(why, `"intercept"`) {
		t.Errorf("nested intercept: %q, want refused", why)
	}
	rpHR := `{"match":[{"host":["h.alice.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.9:80"}],"handle_response":[{"match":{"status_code":[404]},"routes":[{"handle":[{"handler":"static_response","body":"nf"}]}]}]}]}`
	if why := refused(t, e, rpHR); why != "" {
		t.Errorf("reverse_proxy handle_response (control): refused: %q", why)
	}
	if rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "x", "json_data": icpt, "enabled": true}); rec.Code != http.StatusBadRequest {
		t.Errorf("alice's intercept route saved: status %d", rec.Code)
	}
	if rec := e.apiJSON(t, "admin", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "x", "json_data": strings.ReplaceAll(icpt, "i.alice.test", "i.example.test"), "enabled": true}); rec.Code >= 300 {
		t.Errorf("the administrator's intercept route: status %d: %s", rec.Code, rec.Body.String())
	}
	// Stored: held at sync.
	id, err := models.CreateRawRoute(e.db, 1, e.ids["alice"], &models.RawRoute{Label: "icpt", Enabled: true, JSONData: strings.ReplaceAll(icpt, `"body":"nf"`, `"body":"probe-icpt"`)})
	if err != nil {
		t.Fatal(err)
	}
	if pushed := pushedRequests(t, e); strings.Contains(pushed, "probe-icpt") {
		t.Error("alice's stored intercept route was deployed")
	}
	acts, _ := models.ListActivity(e.db, 1, 200)
	found := false
	for _, a := range acts {
		if a.Action == "tenant_route_skipped" && a.Target == "raw:"+strconv.FormatInt(id, 10) {
			found = true
		}
	}
	if !found {
		t.Error("alice's stored intercept route: no tenant_route_skipped entry")
	}
}
