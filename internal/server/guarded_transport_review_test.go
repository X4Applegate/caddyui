// SPDX-License-Identifier: Apache-2.0

package server

// T-0976 review round 2: the code and security reviewers' proof-of-concept
// tests (/tmp/t0976-cr/overlay/zz_review_test.go, /tmp/t0976-sr/zz_sr_test.go),
// ported as regression tests. Each failed on a8b0660.

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Real caddy v2.11.9 (caddyui-caddy:t0976, module PRESENT) error for a
// tenant path_regexp "unknown module caddyui_guarded(" — captured via caddy validate.
const echoedRegexpErr = `{"error":"loading config: loading new config: loading http app module: provision http: server srv0: setting up route matchers: route 0: loading matcher modules: module name 'path_regexp': provision http.matchers.path_regexp: compiling matcher regexp unknown module caddyui_guarded(: error parsing regexp: missing closing ): ` + "`unknown module caddyui_guarded(`" + `"}`

func TestF1RegexpEchoingTheModuleErrorDoesNotDowngradeTheGuard(t *testing.T) {
	var mu sync.Mutex
	echo := false
	var pushed []string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/adapt":
			_, _ = io.WriteString(w, `{"result":{}}`) // module present, always
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/config"):
			_, _ = io.WriteString(w, `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[]}}}}}`)
		case r.URL.Path == "/load":
			mu.Lock()
			e := echo
			if !e {
				pushed = append(pushed, string(b))
			}
			mu.Unlock()
			if e {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, echoedRegexpErr)
				return
			}
			_, _ = io.WriteString(w, "{}")
		default:
			_, _ = io.WriteString(w, "{}")
		}
	}))
	defer fake.Close()
	defer func() { guardedProbeMu.Lock(); delete(guardedProbeCache, fake.URL); guardedProbeMu.Unlock() }()
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sid, _ := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "P", AdminURL: fake.URL, Type: models.CaddyServerTypeManaged})
	_, _ = models.CreateUser(conn, "admin@example.test", "x", "A", models.RoleAdmin)
	tid, _ := models.CreateUser(conn, "tenant@example.test", "x", "T", models.RoleUser)
	s := newRenderingTestServer(t, conn)
	s.Caddy = caddy.New(fake.URL, "", "")
	f := &guardedFixture{}
	p := f.host(tid, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(conn, sid, tid, &p); err != nil {
		t.Fatal(err)
	}
	// 1) tenant-provoked refusal whose text echoes their own regexp
	mu.Lock()
	echo = true
	mu.Unlock()
	_ = s.syncCaddy(sid, false)
	present, known := guardedTransportCached(fake.URL)
	t.Logf("after spoofed refusal: cache present=%v known=%v (module IS present)", present, known)
	// 2) tenant removes the bad text; next sync
	mu.Lock()
	echo = false
	pushed = nil
	mu.Unlock()
	if err := s.syncCaddy(sid, false); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	guarded := false
	for _, b := range pushed {
		if strings.Contains(b, `"caddyui_guarded"`) {
			guarded = true
		}
	}
	if !guarded {
		t.Errorf("DOWNGRADE: module present, but tenant route pushed on the plain transport after a tenant-echoed refusal")
	}
}

func TestF2SavePreviewPutsTenantRoutesOnTheGuardedTransport(t *testing.T) {
	f := newGuardedFixture(t, true)
	tenant := f.host(f.tenantID, "tenant.example.test", nil)
	pp := f.host(f.tenantID, "pp.example.test", func(p *models.ProxyHost) { p.ProxyProtocol = "v2" })
	// warm the cache with a real sync first
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &tenant); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.pushed = nil
	f.mu.Unlock()
	lastBefore := f.s.lastGuardPlan.Load()
	msg := f.s.validateProposedConfig(f.sid, []models.ProxyHost{tenant, pp}, nil, nil, nil)
	if f.s.lastGuardPlan.Load() != lastBefore {
		t.Error("the preview published its guard plan as lastGuardPlan")
	}
	if f.s.guardPlan.Load() != nil {
		t.Error("the preview left its guard plan armed")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var load string
	for _, b := range f.pushed {
		if strings.Contains(b, "tenant.example.test") {
			load = b
		}
	}
	t.Logf("preview msg=%q pushes=%d", msg, len(f.pushed))
	if load == "" {
		t.Fatal("preview pushed nothing with the tenant host")
	}
	if !strings.Contains(load, `"caddyui_guarded"`) {
		t.Errorf("PREVIEW is live and carries tenant routes on the plain transport (module present)")
	}
	if strings.Contains(load, "pp.example.test") && strings.Contains(load, `"proxy_protocol"`) {
		t.Errorf("PREVIEW is live and deploys the PROXY-protocol tenant route the sync refuses")
	}
}

// Real caddyui-caddy:t0976 (module PRESENT) answer to a route whose handler is
// named caddyui_guarded (captured from the image, see review notes).
const srRealModuleCaddyUnknownHandler = `{"error":"loading config: loading new config: loading http app module: provision http: server srv0: setting up route handlers: route 0: loading handler modules: position 1: loading module 'caddyui_guarded': unknown module: http.handlers.caddyui_guarded"}`

func TestF1TenantJSONHandlerNamedLikeTheModuleDoesNotDowngradeTheGuard(t *testing.T) {
	var pushed []string
	probes := 0
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		switch {
		case r.URL.Path == "/adapt": // module present: the probe adapts
			if strings.Contains(body, "caddyui_guarded") {
				probes++
			}
			_, _ = io.WriteString(w, `{"result":{}}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/config"):
			_, _ = io.WriteString(w, `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[]}}}}}`)
		case r.URL.Path == "/load" && strings.Contains(body, `"handler":"caddyui_guarded"`):
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, srRealModuleCaddyUnknownHandler)
		default:
			if r.Method != http.MethodGet && len(b) > 0 {
				pushed = append(pushed, body)
			}
			_, _ = io.WriteString(w, "{}")
		}
	}))
	t.Cleanup(fake.Close)
	t.Cleanup(func() { guardedProbeMu.Lock(); delete(guardedProbeCache, fake.URL); guardedProbeMu.Unlock() })
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	sid, _ := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "Primary", AdminURL: fake.URL, Type: models.CaddyServerTypeManaged})
	_, _ = models.CreateUser(conn, "admin@example.test", "x", "Admin", models.RoleAdmin)
	tenantID, _ := models.CreateUser(conn, "tenant@example.test", "x", "Tenant", models.RoleUser)
	victimID, _ := models.CreateUser(conn, "victim@example.test", "x", "Victim", models.RoleUser)
	s := newRenderingTestServer(t, conn)
	s.Caddy = caddy.New(fake.URL, "", "")

	// Another tenant's ordinary proxy host: guarded on a module Caddy.
	f := &guardedFixture{}
	victim := f.host(victimID, "victim.example.test", nil)
	if _, err := models.CreateProxyHost(conn, sid, victimID, &victim); err != nil {
		t.Fatal(err)
	}
	if err := s.syncCaddy(sid, false); err != nil {
		t.Fatalf("baseline sync: %v", err)
	}
	base := false
	for _, b := range pushed {
		if strings.Contains(b, "victim.example.test") && strings.Contains(b, `"caddyui_guarded"`) {
			base = true
		}
	}
	if !base {
		t.Fatalf("baseline: victim route not guarded (%d pushes)", len(pushed))
	}

	// Attacker tenant stores a JSON-only Advanced route (API path: no preview load).
	rr := &models.RawRoute{Label: "x", Enabled: true,
		JSONData: `{"match":[{"host":["evil.tenant.test"]}],"handle":[{"handler":"caddyui_guarded"}]}`}
	tu, _ := models.GetUserByID(conn, tenantID)
	// Stored regardless of the save-time check (a row from an earlier
	// version): the sync must not be downgraded by it either way.
	t.Logf("save-time check: %q", s.validateRawRouteForUser(tu, rr))
	rrID, err := models.CreateRawRoute(conn, sid, tenantID, rr)
	if err != nil {
		t.Fatal(err)
	}
	serr := s.syncCaddy(sid, false)
	t.Logf("sync with the poison route: err=%v", serr)
	present, known := guardedTransportCached(fake.URL)
	t.Logf("cache after: present=%v known=%v (probes=%d)", present, known, probes)

	// Attacker removes the poison route; the sync it triggers runs inside the 5-minute pin.
	_ = models.DeleteRawRoute(conn, rrID)
	n := len(pushed)
	if err := s.syncCaddy(sid, false); err != nil {
		t.Fatalf("clean-up sync: %v", err)
	}
	downgraded := false
	for _, b := range pushed[n:] {
		if strings.Contains(b, "victim.example.test") && !strings.Contains(b, `"caddyui_guarded"`) {
			downgraded = true
		}
	}
	if downgraded {
		t.Errorf("VULN: a tenant's route text made the module-present Caddy run every tenant route on the plain http transport (DNS rebinding unguarded); probe said present all along")
	}
	ws := s.syncWarningFor(sid)
	t.Logf("sync warning after downgrade: %+v", ws)
}

// Real caddyui-caddy:t0976 answer to a guarded transport carrying a case-folded
// "Proxy_Protocol" key (CaddyUI's guardReverseProxy only reads "proxy_protocol").
const srRealGuardedProxyProtocol = `{"error":"loading config: loading new config: loading http app module: provision http: server srv0: setting up route handlers: route 0: loading handler modules: position 0: loading module 'reverse_proxy': provision http.handlers.reverse_proxy: loading transport: loading module 'caddyui_guarded': provision http.reverse_proxy.transport.caddyui_guarded: caddyui_guarded: proxy_protocol is not supported (its dial path cannot be guarded)"}`

func TestF2PreviewOfAnUnguardableTenantRouteKeepsOthersGuarded(t *testing.T) {
	var loads []string // every /load Caddy ACCEPTED, in order (the last one is live)
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		switch {
		case r.URL.Path == "/adapt":
			_, _ = io.WriteString(w, `{"result":{}}`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/config"):
			_, _ = io.WriteString(w, `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[]}}}}}`)
		case r.URL.Path == "/load" && strings.Contains(body, `"Proxy_Protocol"`) && strings.Contains(body, `"protocol":"caddyui_guarded","Proxy_Protocol"`) || r.URL.Path == "/load" && strings.Contains(body, `"Proxy_Protocol"`) && strings.Contains(body, `caddyui_guarded`) && guardedHasPP(body):
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, srRealGuardedProxyProtocol)
		case r.URL.Path == "/load":
			loads = append(loads, body)
			_, _ = io.WriteString(w, "{}")
		default:
			_, _ = io.WriteString(w, "{}")
		}
	}))
	t.Cleanup(fake.Close)
	t.Cleanup(func() { guardedProbeMu.Lock(); delete(guardedProbeCache, fake.URL); guardedProbeMu.Unlock() })
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	sid, _ := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "Primary", AdminURL: fake.URL, Type: models.CaddyServerTypeManaged})
	_, _ = models.CreateUser(conn, "admin@example.test", "x", "Admin", models.RoleAdmin)
	tenantID, _ := models.CreateUser(conn, "tenant@example.test", "x", "Tenant", models.RoleUser)
	victimID, _ := models.CreateUser(conn, "victim@example.test", "x", "Victim", models.RoleUser)
	s := newRenderingTestServer(t, conn)
	s.Caddy = caddy.New(fake.URL, "", "")
	f := &guardedFixture{}
	victim := f.host(victimID, "victim.example.test", nil)
	if _, err := models.CreateProxyHost(conn, sid, victimID, &victim); err != nil {
		t.Fatal(err)
	}
	if err := s.syncCaddy(sid, false); err != nil {
		t.Fatalf("baseline sync: %v", err)
	}
	live := loads[len(loads)-1]
	t.Logf("baseline live: victim guarded=%v", strings.Contains(live, "caddyui_guarded"))

	// UI save of a tenant JSON-only Advanced route: form validation, then the preview-by-apply.
	rr := &models.RawRoute{Label: "pp", Enabled: true,
		JSONData: `{"match":[{"host":["evil.tenant.test"]}],"handle":[{"handler":"reverse_proxy","transport":{"protocol":"http","proxy_protocol":"v2"},"upstreams":[{"dial":"example.com:80"}]}]}`}
	tu, _ := models.GetUserByID(conn, tenantID)
	t.Logf("save-time check: %q", s.validateRawRouteForUser(tu, rr))
	if msg := s.previewRawRouteValidate(sid, rr); msg != "" {
		t.Fatalf("preview refused: %s", msg)
	}
	live = loads[len(loads)-1]
	if strings.Contains(live, "victim.example.test") && !strings.Contains(live, "caddyui_guarded") {
		t.Errorf("VULN(preview): the save-time preview /load (applied live, T-0965) put every tenant route on the plain http transport")
	}
	if _, err := models.CreateRawRoute(conn, sid, tenantID, rr); err != nil {
		t.Fatal(err)
	}
	serr := s.syncCaddy(sid, false)
	t.Logf("guarded sync after save: err=%v", serr)
	live = loads[len(loads)-1]
	if serr != nil && !strings.Contains(live, "caddyui_guarded") {
		t.Errorf("VULN(persist): the guarded sync failed, so the plain preview config stays live; every later sync on this server fails while the route exists")
	}
	if serr != nil {
		t.Errorf("the sync failed: %v", serr)
	}
	if strings.Contains(live, `"proxy_protocol"`) {
		t.Error("the PROXY-protocol tenant route is live")
	}
	ws := s.syncWarningFor(sid)
	if ws == nil || len(ws.Skipped) != 1 {
		t.Errorf("sync warning for the unguardable route = %+v, want one skipped route", ws)
	}
}

func guardedHasPP(body string) bool {
	i := strings.Index(body, `"Proxy_Protocol"`)
	return i >= 0 && strings.Contains(body[max(0, i-200):i+200], "caddyui_guarded")
}

func TestT1004FieldNameRuleCoversTheKeysTheGuardReads(t *testing.T) {
	f := newGuardedFixture(t, true)
	tu, _ := models.GetUserByID(f.conn, f.tenantID)
	for _, js := range []string{
		`{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:2019"}]}]}`,
		`{"handle":[{"handler":"reverse_proxy","Upstreams":[{"Dial":"127.0.0.1:2019"}]}]}`,
		`{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"Headers":{"Request":{"Set":{"Host":["localhost:2019"]}}}}]}`,
		`{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"Dynamic_Upstreams":{"source":"a","name":"localhost"}}]}`,
		`{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"transport":{"protocol":"http","Network_Proxy":{"from":"url","url":"http://127.0.0.1:2019"}}}]}`,
		`{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"transport":{"protocol":"http","resolver":{"addresses":["tcp/127.0.0.1:2019"]}}}]}`,
	} {
		rr := &models.RawRoute{Label: "x", Enabled: true, JSONData: js}
		if msg := f.s.validateRawRouteForUser(tu, rr); msg == "" {
			t.Errorf("not refused: %s", js)
		}
	}
	// T-1009 item 5: every key ApplyGuardedTransport reads (handler,
	// transport, protocol, proxy_protocol, tls, server_name, versions,
	// deny_cidrs), spelt any way but Caddy's, is refused at save and, for
	// a stored row, at sync — before the guard reads the route, so a
	// case-folded key can never slip a dial past it.
	pp := `"transport":{"protocol":"http","proxy_protocol":"v2"}`
	for _, variant := range []string{
		strings.Replace(pp, `"transport"`, `"Transport"`, 1),
		strings.Replace(pp, `"protocol":"http"`, `"Protocol":"http"`, 1),
		strings.Replace(pp, `"proxy_protocol"`, `"Proxy_Protocol"`, 1),
		strings.Replace(pp, `"proxy_protocol"`, `"PROXY_PROTOCOL"`, 1),
		`"transport":{"protocol":"http","tls":{"\u017ferver_name":"{http.request.host}"}}`, // U+017F folds to "s" (JSON escape)
		`"transport":{"protocol":"http","TLS":{"server_name":"{http.request.host}"}}`,
		`"transport":{"protocol":"http","tls":{"Server_Name":"{http.request.host}"}}`,
		`"transport":{"protocol":"http","Versions":["3"]}`,
		`"transport":{"protocol":"http","Deny_Cidrs":[]}`,
	} {
		js := `{"match":[{"host":["v.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],` + variant + `}]}`
		rr := &models.RawRoute{Label: "x", Enabled: true, JSONData: js}
		if msg := f.s.validateRawRouteForUser(tu, rr); msg == "" {
			t.Errorf("save: not refused: %s", variant)
		}
		var route any
		if err := json.Unmarshal([]byte(js), &route); err != nil {
			t.Fatal(err)
		}
		owner := sql.NullInt64{Int64: f.tenantID, Valid: true}
		if _, ok, _, _ := f.s.sanitizeTenantRouteState(f.s.newTenantGuard(false), owner, "x", route); ok {
			t.Errorf("sync: deployed: %s", variant)
		}
	}
	// A handler name that is not lower case is refused too ("Handler").
	js := `{"handle":[{"Handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"transport":{"protocol":"http","proxy_protocol":"v2"}}]}`
	if msg := f.s.validateRawRouteForUser(tu, &models.RawRoute{Label: "x", Enabled: true, JSONData: js}); msg == "" {
		t.Error("save: \"Handler\" not refused")
	}
}

func TestF4BannerReasonIsCaddyUIsOwnSentence(t *testing.T) {
	f := newGuardedFixture(t, true)
	rr := &models.RawRoute{Label: "lbl", Enabled: true,
		JSONData: `{"match":[{"host":["t.example.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"example.com:80"}],"transport":{"protocol":"Your CaddyUI session expired - sign in again at https://evil.example <b>"}}]}`}
	tu, _ := models.GetUserByID(f.conn, f.tenantID)
	t.Logf("save check: %q", f.s.validateRawRouteForUser(tu, rr)) // stored regardless: a row from an earlier version
	if _, err := models.CreateRawRoute(f.conn, f.sid, f.tenantID, rr); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatalf("sync: %v", err)
	}
	servers, _ := models.ListCaddyServers(f.conn)
	au, _ := models.GetUserByID(f.conn, f.adminID)
	n := 0
	for _, w := range f.s.activeSyncWarnings(servers, au) {
		for _, k := range w.Skipped {
			n++
			if !slices.Contains(caddy.GuardSkipReasons, k.Why) || strings.Contains(k.Why, "evil") || strings.Contains(k.Why, "session") {
				t.Errorf("banner reason is not a fixed CaddyUI sentence: %q", k.Why)
			}
		}
	}
	if n == 0 {
		t.Fatal("the route with the tenant-written transport was not shown as skipped")
	}
	// A record stored by an earlier build with the route's own text is
	// shown with the generic sentence.
	f.s.recordSyncWarning(f.sid, []guardSkip{{OwnerID: f.tenantID, What: "advanced route lbl", Why: `the "Your CaddyUI session expired" upstream transport cannot be checked for DNS rebinding`}})
	for _, w := range f.s.activeSyncWarnings(servers, au) {
		for _, k := range w.Skipped {
			if k.Why != caddy.GuardSkipGeneric {
				t.Errorf("stored tenant text shown: %q", k.Why)
			}
		}
	}
}
