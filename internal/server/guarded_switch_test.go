// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"github.com/X4Applegate/caddyui/internal/auth"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1011: the per-server "Use the guarded transport" switch.

func pushedMention(f *guardedFixture, s string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, b := range f.pushed {
		if strings.Contains(b, s) {
			n++
		}
	}
	return n
}

// Off: a sync of a Caddy that HAS the module puts no route on the guarded
// transport, and the tenant route is still deployed (plain http).
func TestGuardedSwitchOffSyncEmitsNoGuardedTransport(t *testing.T) {
	f := newGuardedFixture(t, true)
	p := f.host(f.tenantID, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	if err := models.SetSetting(f.conn, guardedOffKey(f.sid), "1"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if n := pushedMention(f, "caddyui_guarded"); n != 0 {
		t.Errorf("%d pushed configs reference caddyui_guarded with the switch off", n)
	}
	if pushedMention(f, "tenant.example.test") == 0 {
		t.Error("the tenant route was not deployed")
	}
	// On again (the default): the guarded transport comes back.
	if err := models.DeleteSetting(f.conn, guardedOffKey(f.sid)); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if pushedMention(f, `"protocol":"caddyui_guarded"`) == 0 {
		t.Error("switch back on: no pushed config uses the guarded transport")
	}
}

// Off: a guarded transport anywhere in Caddy's current config (a server
// CaddyUI does not manage, kept as is by the sync) is put back on plain http,
// so autosave.json loads on a stock Caddy.
func TestGuardedSwitchOffScrubsEveryReference(t *testing.T) {
	f := newGuardedFixture(t, true)
	p := f.host(f.adminID, "admin.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.adminID, &p); err != nil {
		t.Fatal(err)
	}
	f.current = `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[]},"other":{"listen":[":9443"],"routes":[{"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","transport":{"protocol":"caddyui_guarded","deny_cidrs":["10.0.0.1"]},"upstreams":[{"dial":"a:1"}]}]}]}]}]}}}}}`
	if err := models.SetSetting(f.conn, guardedOffKey(f.sid), "1"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if n := pushedMention(f, "caddyui_guarded"); n != 0 {
		t.Errorf("%d pushed configs still reference caddyui_guarded", n)
	}
	if pushedMention(f, `"dial":"a:1"`) == 0 {
		t.Error("the unmanaged server's route was dropped instead of kept on plain http")
	}
	// Switch on: CaddyUI leaves other servers' transports alone.
	f.mu.Lock()
	f.pushed = nil
	f.mu.Unlock()
	_ = models.DeleteSetting(f.conn, guardedOffKey(f.sid))
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if pushedMention(f, `"deny_cidrs":["10.0.0.1"]`) == 0 {
		t.Error("switch on: an existing guarded transport was rewritten")
	}
}

// The save preview (whose /load is applied, T-0965) honours the switch too.
func TestGuardedSwitchOffSavePreview(t *testing.T) {
	f := newGuardedFixture(t, true)
	p := f.host(f.tenantID, "tenant.example.test", nil)
	if err := models.SetSetting(f.conn, guardedOffKey(f.sid), "1"); err != nil {
		t.Fatal(err)
	}
	if msg := f.s.validateProposedConfig(f.sid, []models.ProxyHost{p}, nil, nil, nil); msg != "" {
		t.Fatal(msg)
	}
	if pushedMention(f, "tenant.example.test") == 0 {
		t.Fatal("preview pushed nothing")
	}
	if n := pushedMention(f, "caddyui_guarded"); n != 0 {
		t.Errorf("preview with the switch off references caddyui_guarded (%d)", n)
	}
}

func TestGuardedSwitchRouteIsAdminOnly(t *testing.T) {
	f := newGuardedFixture(t, true)
	rt, ok := f.s.Routes().(chi.Routes)
	if !ok {
		t.Fatal("Routes is not a chi router")
	}
	found := false
	_ = chi.Walk(rt, func(method, route string, _ http.Handler, mws ...func(http.Handler) http.Handler) error {
		if method != http.MethodPost || route != "/servers/{id}/guarded-transport" {
			return nil
		}
		found = true
		admin := false
		for _, mw := range mws {
			if strings.Contains(runtime.FuncForPC(reflect.ValueOf(mw).Pointer()).Name(), "requireAdmin") {
				admin = true
			}
		}
		if !admin {
			t.Error("POST /servers/{id}/guarded-transport is not behind requireAdmin")
		}
		return nil
	})
	if !found {
		t.Fatal("POST /servers/{id}/guarded-transport is not registered")
	}
}

func guardedSwitchRequest(f *guardedFixture, id, enabled string) *httptest.ResponseRecorder {
	return guardedSwitchRequestTo(f.s, id, enabled)
}

func guardedSwitchRequestTo(s *Server, id, enabled string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/servers/"+id+"/guarded-transport", strings.NewReader(url.Values{"enabled": {enabled}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", id)
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rc))
	// T-1021 item 6: the handler checks for an administrator itself.
	req = req.WithContext(context.WithValue(req.Context(), auth.ContextUserKey, &models.User{ID: 1, Role: models.RoleAdmin}))
	w := httptest.NewRecorder()
	s.setGuardedTransportHandler(w, req)
	return w
}

func TestGuardedSwitchHandlerStoresLogsAndSyncs(t *testing.T) {
	f := newGuardedFixture(t, true)
	p := f.host(f.tenantID, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	sid := strconv.FormatInt(f.sid, 10)
	if w := guardedSwitchRequest(f, sid, "maybe"); w.Code != http.StatusBadRequest {
		t.Errorf("enabled=maybe: %d, want 400", w.Code)
	}
	if f.s.guardedTransportDisabled(f.sid) {
		t.Fatal("a bad value changed the setting")
	}
	w := guardedSwitchRequest(f, sid, "0")
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "flash=") {
		t.Fatalf("off: %d %s", w.Code, w.Header().Get("Location"))
	}
	if !f.s.guardedTransportDisabled(f.sid) {
		t.Error("setting not stored")
	}
	if got := f.s.guardedStates([]models.CaddyServer{{ID: f.sid, Type: models.CaddyServerTypeManaged}})[f.sid]; got != "off" {
		t.Errorf("state %q, want off", got)
	}
	if pushedMention(f, "tenant.example.test") == 0 || pushedMention(f, "caddyui_guarded") != 0 {
		t.Error("turning it off did not sync the server onto the plain transport")
	}
	var n int
	if err := f.conn.QueryRow("SELECT COUNT(*) FROM activity_log WHERE action = 'guarded_transport_off' AND server_id = ?", f.sid).Scan(&n); err != nil || n != 1 {
		t.Errorf("activity log entries %d (%v), want 1", n, err)
	}
	if w := guardedSwitchRequest(f, sid, "1"); w.Code != http.StatusSeeOther {
		t.Fatalf("on: %d", w.Code)
	}
	if f.s.guardedTransportDisabled(f.sid) {
		t.Error("setting still off")
	}
	if pushedMention(f, `"protocol":"caddyui_guarded"`) == 0 {
		t.Error("turning it on did not sync the guarded transport back")
	}
}

// T-1009 round-3 note 1: Caddy refuses the module, CaddyUI cannot confirm it
// is gone: the sync still fails closed, but the error says the way out.
func TestGuardedRefusalUnconfirmedTellsTheOperator(t *testing.T) {
	s := &Server{}
	cl := caddy.New("http://127.0.0.1:1", "", "")
	plan := &guardedPlan{s: s, cl: cl}
	plan.emitted.Store(true)
	s.guardPlan.Store(plan)
	defer s.guardPlan.Store(nil)
	old := guardedTransportProbe
	guardedTransportProbe = func(*caddy.Client) (bool, bool, bool) { return false, false, false }
	defer func() { guardedTransportProbe = old }()
	err := s.guardedLoadError(cl, errString(stockCaddyUnknownTransport), errString("caddy rejected proposed config"))
	if err == nil || !strings.Contains(err.Error(), "Use the guarded transport") {
		t.Fatalf("error %v does not tell the operator about the switch", err)
	}
	var missing *guardedModuleMissingError
	if errors.As(err, &missing) {
		t.Error("an unconfirmed refusal was treated as module gone")
	}
}

func TestStripGuardedTransport(t *testing.T) {
	cfg := map[string]any{"a": []any{
		map[string]any{"handler": "reverse_proxy", "transport": map[string]any{"protocol": "caddyui_guarded", "deny_cidrs": []any{"1.2.3.4"}, "dial_timeout": "1s"}},
		map[string]any{"handler": "reverse_proxy", "transport": map[string]any{"protocol": "http"}},
		map[string]any{"x": map[string]any{"transport": map[string]any{"protocol": "caddyui_guarded"}}},
	}}
	if !caddy.ReferencesGuardedTransport(cfg) {
		t.Fatal("not detected")
	}
	if n := caddy.StripGuardedTransport(cfg); n != 2 {
		t.Errorf("changed %d, want 2", n)
	}
	if caddy.ReferencesGuardedTransport(cfg) {
		t.Error("still referenced")
	}
	tr := cfg["a"].([]any)[0].(map[string]any)["transport"].(map[string]any)
	if tr["protocol"] != "http" || tr["deny_cidrs"] != nil || tr["dial_timeout"] != "1s" {
		t.Errorf("transport %v", tr)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

// Off: a tenant route the guarded transport cannot check (PROXY protocol) is
// deployed on plain http like on a stock Caddy, not left out with a warning.
func TestGuardedSwitchOffDeploysUnguardableTenantRoute(t *testing.T) {
	f := newGuardedFixture(t, true)
	p := f.host(f.tenantID, "pp.example.test", func(p *models.ProxyHost) { p.ProxyProtocol = "v2" })
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	if err := models.SetSetting(f.conn, guardedOffKey(f.sid), "1"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if pushedMention(f, "pp.example.test") == 0 {
		t.Error("switch off: the PROXY-protocol tenant route was left out")
	}
	if w := f.s.syncWarningFor(f.sid); w != nil {
		t.Errorf("switch off: sync warning %+v", w)
	}
	f.mu.Lock()
	probes := f.probes
	f.mu.Unlock()
	if probes != 0 {
		t.Errorf("switch off: module probed %d times", probes)
	}
}

// Off: the save preview deploys an unguardable tenant route too (the preview
// plan reads the same per-server switch).
func TestGuardedSwitchOffSavePreviewDeploysUnguardableRoute(t *testing.T) {
	f := newGuardedFixture(t, true)
	p := f.host(f.tenantID, "pp.example.test", func(p *models.ProxyHost) { p.ProxyProtocol = "v2" })
	if err := models.SetSetting(f.conn, guardedOffKey(f.sid), "1"); err != nil {
		t.Fatal(err)
	}
	if msg := f.s.validateProposedConfig(f.sid, []models.ProxyHost{p}, nil, nil, nil); msg != "" {
		t.Fatal(msg)
	}
	if pushedMention(f, "pp.example.test") == 0 {
		t.Error("preview with the switch off left the PROXY-protocol tenant route out")
	}
}

// Review r1 bug 1: an admin Advanced route (on :443, on :80 and on its own
// listener) that names caddyui_guarded itself must not reach Caddy with the
// switch off — neither in the /load nor in the subtree writes that follow it.
func TestGuardedSwitchOffScrubsAdminRawRoutesInEveryWrite(t *testing.T) {
	f := newGuardedFixture(t, true)
	rp := `{"handler":"reverse_proxy","transport":{"protocol":"caddyui_guarded"},"upstreams":[{"dial":"10.9.9.9:80"}]}`
	for i, rr := range []models.RawRoute{
		{Label: "tls", JSONData: `{"match":[{"host":["raw.example.test"]}],"handle":[` + rp + `]}`, Enabled: true},
		{Label: "own", JSONData: `{"match":[{"host":["own.example.test"]}],"handle":[` + rp + `]}`, Enabled: true, Listen: `[":7070"]`},
	} {
		rr := rr
		if _, err := models.CreateRawRoute(f.conn, f.sid, 0, &rr); err != nil {
			t.Fatalf("raw route %d: %v", i, err)
		}
	}
	if err := models.SetSetting(f.conn, guardedOffKey(f.sid), "1"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if pushedMention(f, "10.9.9.9:80") == 0 {
		t.Fatal("the admin raw routes were not deployed")
	}
	if n := pushedMention(f, "caddyui_guarded"); n != 0 {
		t.Errorf("%d writes to Caddy still name caddyui_guarded with the switch off", n)
	}
	// T-1021 item 8: the own-listener route also reaches Caddy in a write
	// of its own after the /load; that write is checked on its own.
	f.mu.Lock()
	sub := 0
	for _, b := range f.pushed {
		if strings.Contains(b, "own.example.test") && !strings.Contains(b, `"apps"`) {
			sub++
			if strings.Contains(b, "caddyui_guarded") {
				t.Errorf("subtree write names caddyui_guarded: %.200s", b)
			}
		}
	}
	f.mu.Unlock()
	if sub == 0 {
		t.Error("no subtree write carried the own-listener route; the check above proved nothing")
	}
}

// The subtree values are scrubbed on their own too, also when they are not
// the maps the /load carried (review round 1).
func TestScrubGuardedTransportAlsoValues(t *testing.T) {
	f := newGuardedFixture(t, true)
	if err := models.SetSetting(f.conn, guardedOffKey(f.sid), "1"); err != nil {
		t.Fatal(err)
	}
	g := func() map[string]any {
		return map[string]any{"handler": "reverse_proxy", "transport": map[string]any{"protocol": "caddyui_guarded"}}
	}
	routes := []any{g()}
	listen := map[string]map[string]any{"raw_7070": {"routes": []any{g()}}}
	// T-1021 item 8: also a value nested in a subroute, and a proposed
	// config that shares nothing with them, so only the explicit subtree
	// scrub can clean them.
	nested := []any{map[string]any{"handler": "subroute", "routes": []any{map[string]any{"handle": []any{g()}}}}}
	proposed := map[string]any{"apps": map[string]any{"http": map[string]any{"servers": map[string]any{"srv0": map[string]any{"routes": []any{map[string]any{"handle": []any{g()}}}}}}}}
	f.s.scrubGuardedTransport(f.sid, f.s.caddyClient(), proposed, routes, listen, nested)
	if caddy.ReferencesGuardedTransport(routes) || caddy.ReferencesGuardedTransport(listen["raw_7070"]) || caddy.ReferencesGuardedTransport(nested) {
		t.Error("subtree values still use caddyui_guarded")
	}
	if caddy.ReferencesGuardedTransport(proposed) {
		t.Error("proposed config still uses caddyui_guarded")
	}

	// Control: with the switch on, the same call leaves every value alone,
	// so the checks above are the scrub's doing and not the fixture's.
	if err := models.DeleteSetting(f.conn, guardedOffKey(f.sid)); err != nil {
		t.Fatal(err)
	}
	routes2, listen2 := []any{g()}, map[string]map[string]any{"raw_7070": {"routes": []any{g()}}}
	f.s.scrubGuardedTransport(f.sid, f.s.caddyClient(), map[string]any{}, routes2, listen2)
	if !caddy.ReferencesGuardedTransport(routes2) || !caddy.ReferencesGuardedTransport(listen2["raw_7070"]) {
		t.Error("switch on: subtree values were scrubbed anyway")
	}
}

// Review round 1 bug 2: the layer4 save preview (an applied /load of the live
// config) does not carry a guarded transport back with the switch off.
func TestGuardedSwitchOffScrubsLayer4Preview(t *testing.T) {
	f := newGuardedFixture(t, true)
	f.current = `{"apps":{"http":{"servers":{"other":{"listen":[":9443"],"routes":[{"handle":[{"handler":"reverse_proxy","transport":{"protocol":"caddyui_guarded"},"upstreams":[{"dial":"a:1"}]}]}]}}}}}`
	if err := models.SetSetting(f.conn, guardedOffKey(f.sid), "1"); err != nil {
		t.Fatal(err)
	}
	p := models.Layer4Proxy{Name: "ssh", Protocol: "tcp", ListenPort: 2222, UpstreamHost: "10.0.0.5", UpstreamPort: 22, Enabled: true}
	_ = f.s.previewLayer4Validate(f.sid, &p)
	if pushedMention(f, `"dial":"a:1"`) == 0 {
		t.Fatal("the layer4 preview pushed nothing")
	}
	if n := pushedMention(f, "caddyui_guarded"); n != 0 {
		t.Errorf("layer4 preview with the switch off names caddyui_guarded (%d)", n)
	}
}
