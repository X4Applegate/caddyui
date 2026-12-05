// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1043 (review of T-0970). Names a test reads: a Unicode name and the
// punycode form Caddy's host matcher turns it into (idna.ToASCII).
//
//	bücher.example  -> xn--bcher-kva.example
//	BÜCHER.example  -> xn--BCHER-2pa.example (served as xn--bcher-2pa.example)
//	münchen.example -> xn--mnchen-3ya.example
//	zürich.example  -> xn--zrich-kva.example
//	köln.example    -> xn--kln-sna.example

func addProxy(t *testing.T, e *secEnv, owner int64, domains, dial string) int64 {
	t.Helper()
	id, err := models.CreateProxyHost(e.db, 1, owner, &models.ProxyHost{Domains: domains, ForwardScheme: "http", ForwardHost: dial, ForwardPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func addRedirect(t *testing.T, e *secEnv, owner int64, domains, target string) int64 {
	t.Helper()
	id, err := models.CreateRedirectionHost(e.db, 1, owner, &models.RedirectionHost{Domains: domains, ForwardScheme: "https", ForwardDomain: target, ForwardHTTPCode: 301, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// keptAtSync runs the sync-time claim check over the server's stored rows
// and returns the ids it keeps, keyed "proxy:ID", "redirect:ID", "raw:ID".
func keptAtSync(t *testing.T, e *secEnv) map[string]bool {
	t.Helper()
	proxies, redirs, raws, _, ok := e.s.serverResources(1)
	if !ok {
		t.Fatal("serverResources failed")
	}
	kp, kr, kraw := e.s.withoutForeignHostClaims(0, proxies, redirs, raws)
	out := map[string]bool{}
	for _, p := range kp {
		out["proxy:"+strconv.FormatInt(p.ID, 10)] = true
	}
	for _, rd := range kr {
		out["redirect:"+strconv.FormatInt(rd.ID, 10)] = true
	}
	for _, rr := range kraw {
		out["raw:"+strconv.FormatInt(rr.ID, 10)] = true
	}
	return out
}

func heldActivity(t *testing.T, e *secEnv) map[string]string {
	t.Helper()
	acts, err := models.ListActivity(e.db, 1, 500)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, a := range acts {
		if a.Action == "host_claim_held" {
			out[a.Target] = a.Detail
		}
	}
	return out
}

// pushedRequests runs a real sync against the fake Caddy and returns what
// it sent.
func pushedRequests(t *testing.T, e *secEnv) string {
	t.Helper()
	e.mu.Lock()
	e.reqs = nil
	e.mu.Unlock()
	if err := e.s.syncCaddy(1, false); err != nil {
		t.Logf("sync: %v", err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return strings.Join(e.reqs, "\n")
}

// Finding 1 (BLOCKER): a non-admin's proxy host or redirect stored with
// the other spelling of another account's name (before the claim checks
// compared IDN forms) is held at sync, and models.DomainsConflict flags
// the pair. The rows are written straight to the database, as an older
// version could have stored them.
func TestSyncHoldsTenantIDNTwinsOfForeignRows(t *testing.T) {
	e := newSecEnv(t)
	alice, bob := e.ids["alice"], e.ids["bob"]

	adminProxy := addProxy(t, e, 0, "bücher.example", "10.0.0.31")
	aliceProxy := addProxy(t, e, alice, "xn--bcher-kva.example", "203.0.113.31")
	adminRedir := addRedirect(t, e, 0, "münchen.example", "admin-target.example")
	aliceRedir := addRedirect(t, e, alice, "xn--mnchen-3ya.example", "alice-target.example")
	// A redirect on an administrator's proxy host's name (across kinds).
	aliceCross := addRedirect(t, e, alice, "XN--BCHER-KVA.example", "alice-cross.example")
	// Between two non-admins the older row keeps the name, whichever
	// spelling it uses.
	bobOld := addProxy(t, e, bob, "zürich.example", "203.0.113.33")
	aliceNew := addProxy(t, e, alice, "xn--zrich-kva.example", "203.0.113.34")
	aliceOld := addProxy(t, e, alice, "xn--kln-sna.example", "203.0.113.35")
	bobNew := addProxy(t, e, bob, "köln.example", "203.0.113.36")
	aliceFine := addProxy(t, e, alice, "ok.alice.test", "203.0.113.39")

	key := func(kind string, id int64) string { return kind + ":" + strconv.FormatInt(id, 10) }
	held := []string{key("proxy", aliceProxy), key("redirect", aliceRedir), key("redirect", aliceCross), key("proxy", aliceNew), key("proxy", bobNew)}
	kept := []string{key("proxy", adminProxy), key("redirect", adminRedir), key("proxy", bobOld), key("proxy", aliceOld), key("proxy", aliceFine)}

	got := keptAtSync(t, e)
	for _, k := range held {
		if got[k] {
			t.Errorf("%s (another account's name in its other spelling) is deployed", k)
		}
	}
	for _, k := range kept {
		if !got[k] {
			t.Errorf("%s is not deployed; it keeps its name", k)
		}
	}

	// Through a real sync: held rows are not pushed, are recorded like
	// other held rows, and stay in the database.
	out := pushedRequests(t, e)
	for _, s := range []string{"203.0.113.31", "alice-target.example", "alice-cross.example", "203.0.113.34", "203.0.113.36"} {
		if strings.Contains(out, s) {
			t.Errorf("the sync pushed a held row (%s): %s", s, excerpt(out, s))
		}
	}
	for _, s := range []string{"10.0.0.31", "admin-target.example", "203.0.113.33", "203.0.113.35", "203.0.113.39"} {
		if !strings.Contains(out, s) {
			t.Errorf("the sync did not push %s", s)
		}
	}
	acts := heldActivity(t, e)
	for _, k := range held {
		if !strings.Contains(acts[k], "another account's") {
			t.Errorf("activity log for %s = %q, want a host_claim_held entry", k, acts[k])
		}
	}
	if p, _ := models.GetProxyHost(e.db, aliceProxy); p == nil || !p.Enabled {
		t.Error("the held proxy host was removed or disabled; it should stay as stored")
	}

	// DomainsConflict flags each pair, in both directions.
	for _, c := range []struct {
		domains   []string
		exProxy   int64
		exRedir   int64
		wantClash bool
	}{
		{[]string{"xn--bcher-kva.example"}, aliceProxy, 0, true},
		{[]string{"xn--mnchen-3ya.example"}, 0, aliceRedir, true},
		{[]string{"BÜCHER.example."}, adminProxy, 0, true},
		{[]string{"münchen.example"}, 0, adminRedir, true},
		{[]string{"xn--zrich-kva.example:443"}, aliceNew, 0, true},
		{[]string{"köln.example"}, bobNew, 0, true},
		{[]string{"fresh.example"}, 0, 0, false},
	} {
		conflict, err := models.DomainsConflict(e.db, 1, c.domains, c.exProxy, c.exRedir)
		if err != nil {
			t.Fatal(err)
		}
		if (conflict != "") != c.wantClash {
			t.Errorf("DomainsConflict(%v) = %q, want a conflict: %v", c.domains, conflict, c.wantClash)
		}
	}
}

// Every account's save of the other spelling of a stored name is refused
// (models.DomainsConflict applies to administrators too).
func TestSaveOfPunycodeTwinIsRefused(t *testing.T) {
	e := newSecEnv(t)
	addProxy(t, e, 0, "bücher.example", "10.0.0.31")
	addRedirect(t, e, 0, "münchen.example", "admin-target.example")
	count := func() int {
		p, _ := models.ListProxyHosts(e.db, 1, 0, true, nil)
		rd, _ := models.ListRedirectionHosts(e.db, 1, 0, true, nil)
		return len(p) + len(rd)
	}
	n0 := count()
	for _, who := range []string{"alice", "admin"} {
		rec := e.apiJSON(t, who, http.MethodPost, "/api/v1/proxy-hosts", map[string]any{"domains": "xn--bcher-kva.example", "forward_scheme": "http", "forward_host": "203.0.113.9", "forward_port": 80, "enabled": true})
		if rec.Code == http.StatusCreated || rec.Code == http.StatusOK {
			t.Errorf("%s: API proxy create of the punycode twin accepted: %d %s", who, rec.Code, rec.Body.String())
		}
		rec = e.apiJSON(t, who, http.MethodPost, "/api/v1/redirection-hosts", map[string]any{"domains": "xn--mnchen-3ya.example", "forward_scheme": "https", "forward_domain": "example.org", "forward_http_code": 301, "enabled": true})
		if rec.Code == http.StatusCreated || rec.Code == http.StatusOK {
			t.Errorf("%s: API redirect create of the punycode twin accepted: %d %s", who, rec.Code, rec.Body.String())
		}
	}
	if n := count(); n != n0 {
		t.Errorf("%d row(s) stored", n-n0)
	}
}

// Finding 4 / item 5: an administrator's Advanced route is deployed as
// written, and Caddy serves the ASCII form of the value as written
// ("BÜCHER.example" serves xn--bcher-2pa.example). A non-admin's proxy
// host on that form, or on the lower-cased form, is held.
func TestSyncHoldsTenantPunycodeNextToAdminUnicodeAdvancedRoute(t *testing.T) {
	e := newSecEnv(t)
	alice := e.ids["alice"]
	for _, h := range []string{"BÜCHER.example", "münchen.example"} {
		if _, err := models.CreateRawRoute(e.db, 1, 0, &models.RawRoute{Label: h, JSONData: claimRoute(h, "10.0.0.41:80"), Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	served := addProxy(t, e, alice, "xn--bcher-2pa.example", "203.0.113.41")
	lowered := addProxy(t, e, alice, "xn--bcher-kva.example", "203.0.113.42")
	munich := addProxy(t, e, alice, "xn--mnchen-3ya.example", "203.0.113.43")
	fine := addProxy(t, e, alice, "ok.alice.test", "203.0.113.44")
	got := keptAtSync(t, e)
	for _, id := range []int64{served, lowered, munich} {
		if got["proxy:"+strconv.FormatInt(id, 10)] {
			t.Errorf("proxy %d (the name of an administrator's Advanced route) is deployed", id)
		}
	}
	if !got["proxy:"+strconv.FormatInt(fine, 10)] {
		t.Error("alice's own proxy host is not deployed")
	}

	// The claim forms of an Advanced route's host value.
	for in, want := range map[string][]string{
		"BÜCHER.example.":       {"xn--bcher-kva.example", "xn--bcher-2pa.example"},
		"XN--BCHER-KVA.example": {"xn--bcher-kva.example"},
		"plain.example":         {"plain.example"},
	} {
		if got := rawRouteClaimHosts(in); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("rawRouteClaimHosts(%q) = %v, want %v", in, got, want)
		}
	}
}

// Findings 2 and 3: names Caddy refuses for the whole http app (a punycode
// label idna.ToASCII rejects; one name written twice in one row) and
// non-ASCII look-alikes are refused when a non-admin saves them.
func TestTenantSaveRefusesNamesCaddyRefuses(t *testing.T) {
	refused := func(t *testing.T, what string, rec *httptest.ResponseRecorder) {
		t.Helper()
		body := rec.Body.String()
		accepted := rec.Code == http.StatusSeeOther || rec.Code == http.StatusCreated ||
			(rec.Code == http.StatusOK && formErrorToast(body) == "" && !strings.Contains(body, `"error"`))
		if accepted {
			t.Errorf("%s: accepted (%d %s)", what, rec.Code, rec.Header().Get("Location"))
		}
	}
	proxyForm := func(d string) url.Values {
		return url.Values{"domains": {d}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.9"}, "forward_port": {"80"}, "enabled": {"on"}}
	}
	redirForm := func(d string) url.Values {
		return url.Values{"domains": {d}, "forward_scheme": {"https"}, "forward_domain": {"example.org"}, "forward_http_code": {"301"}, "enabled": {"on"}}
	}
	names := map[string]string{
		"invalid punycode":          "xn--zz.alice.test",
		"invalid punycode, hyphen":  "xn---abc.alice.test",
		"long s":                    "ſhop.alice.test",
		"Kelvin sign":               "Key.alice.test",
		"same name in capitals":     "a.alice.test,A.alice.test",
		"same name, trailing dot":   "b.alice.test,b.alice.test.",
		"same name, punycode label": "xn--bcher-kva.alice.test, XN--BCHER-KVA.alice.test",
	}
	for what, d := range names {
		t.Run(what, func(t *testing.T) {
			e := newSecEnv(t)
			count := func() int {
				p, _ := models.ListProxyHosts(e.db, 1, 0, true, nil)
				rd, _ := models.ListRedirectionHosts(e.db, 1, 0, true, nil)
				return len(p) + len(rd)
			}
			n0 := count()
			// Each path gets names of its own, so a row one path wrongly
			// stored cannot make the next path refuse for another reason.
			in := func(tag string) string { return strings.ReplaceAll(d, "alice.test", tag+".alice.test") }
			refused(t, "proxy form", e.do(t, "alice", http.MethodPost, "/proxy-hosts", proxyForm(in("pf"))))
			refused(t, "redirect form", e.do(t, "alice", http.MethodPost, "/redirection-hosts", redirForm(in("rf"))))
			refused(t, "proxy API", e.apiJSON(t, "alice", http.MethodPost, "/api/v1/proxy-hosts", map[string]any{"domains": in("pa"), "forward_scheme": "http", "forward_host": "203.0.113.9", "forward_port": 80, "enabled": true}))
			refused(t, "redirect API", e.apiJSON(t, "alice", http.MethodPost, "/api/v1/redirection-hosts", map[string]any{"domains": in("ra"), "forward_scheme": "https", "forward_domain": "example.org", "forward_http_code": 301, "enabled": true}))
			if n := count(); n != n0 {
				t.Errorf("%d row(s) stored", n-n0)
			}
		})
	}
	// Advanced routes: one host matcher value, or two spellings of one
	// name in one matcher.
	raws := map[string]string{
		"invalid punycode":      claimRoute("xn--zz.alice.test", "203.0.113.9:80"),
		"invalid punycode, cap": claimRoute("XN--ZZ.alice.test", "203.0.113.9:80"),
		"long s":                claimRoute("ſhop.alice.test", "203.0.113.9:80"),
		"Kelvin sign":           claimRoute("Key.alice.test", "203.0.113.9:80"),
		"same name twice":       `{"match":[{"host":["a.alice.test","A.alice.test"]}],"handle":[{"handler":"static_response","body":"x"}]}`,
	}
	for what, js := range raws {
		t.Run("raw/"+what, func(t *testing.T) {
			e := newSecEnv(t)
			before := rawRouteCount(t, e)
			rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "x", "json_data": js, "enabled": true})
			if rec.Code != http.StatusBadRequest {
				t.Errorf("API: status %d, want 400: %s", rec.Code, rec.Body.String())
			}
			js = strings.ReplaceAll(js, "alice.test", "form.alice.test")
			rec = e.do(t, "alice", http.MethodPost, "/raw-routes", url.Values{"label": {"x"}, "json_data": {js}, "enabled": {"on"}})
			if rec.Code == http.StatusSeeOther {
				t.Errorf("form: accepted (redirect to %s)", rec.Header().Get("Location"))
			}
			if n := rawRouteCount(t, e); n != before {
				t.Errorf("%d route(s) stored", n-before)
			}
		})
	}
	// The same names in a matcher of two sets are fine (Caddy checks each
	// host matcher on its own), and so are capitals and a trailing dot.
	e := newSecEnv(t)
	rec := e.apiJSON(t, "alice", http.MethodPost, "/api/v1/raw-routes", map[string]any{"label": "ok", "json_data": `{"match":[{"host":["Ok.alice.test."]},{"host":["ok.alice.test"]}],"handle":[{"handler":"static_response","body":"x"}]}`, "enabled": true})
	if rec.Code != http.StatusCreated {
		t.Errorf("two matcher sets naming one host: status %d: %s", rec.Code, rec.Body.String())
	}
	rec = e.apiJSON(t, "alice", http.MethodPost, "/api/v1/proxy-hosts", map[string]any{"domains": "Shop.Alice.test", "forward_scheme": "http", "forward_host": "203.0.113.9", "forward_port": 80, "enabled": true})
	if rec.Code != http.StatusCreated {
		t.Errorf("an ASCII name in capitals: status %d: %s", rec.Code, rec.Body.String())
	}
}

func TestTenantHostnameReIsASCIIOnly(t *testing.T) {
	for _, h := range []string{"ſhop.example.com", "Key.example.com", "bücher.example"} {
		if tenantHostnameRe.MatchString(h) {
			t.Errorf("tenantHostnameRe matches %q", h)
		}
	}
	for _, h := range []string{"Shop.Example.COM", "*.example.com", "xn--bcher-kva.example", "a-b.c0.example"} {
		if !tenantHostnameRe.MatchString(h) {
			t.Errorf("tenantHostnameRe does not match %q", h)
		}
	}
}

// Finding 2: rows already stored with a name Caddy refuses are held at
// sync, so they no longer stop every other row from deploying; real Caddy
// accepts what is left and refuses the rows that were held.
func TestSyncHoldsStoredNamesCaddyRefuses(t *testing.T) {
	e := newSecEnv(t)
	alice := e.ids["alice"]
	badProxy := addProxy(t, e, alice, "xn--zz.alice.test", "203.0.113.51")
	badRedir := addRedirect(t, e, alice, "xn---abc.alice.test", "bad-target.example")
	dupProxy := addProxy(t, e, alice, "dup.alice.test, DUP.alice.test", "203.0.113.52")
	dupRedir := addRedirect(t, e, alice, "r.alice.test, r.alice.test.", "dup-target.example")
	badRaw, err := models.CreateRawRoute(e.db, 1, alice, &models.RawRoute{Label: "bad", JSONData: claimRoute("xn--zz.raw.alice.test", "203.0.113.53:80"), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	dupRaw, err := models.CreateRawRoute(e.db, 1, alice, &models.RawRoute{Label: "dup", JSONData: `{"match":[{"host":["d.raw.alice.test","D.raw.alice.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.54:80"}]}]}`, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	fine := addProxy(t, e, alice, "ok.alice.test", "203.0.113.59")
	// An administrator's rows are not held (Caddy shows the administrator
	// the error); only a non-admin's.
	key := func(kind string, id int64) string { return kind + ":" + strconv.FormatInt(id, 10) }
	held := []string{key("proxy", badProxy), key("redirect", badRedir), key("proxy", dupProxy), key("redirect", dupRedir), key("raw", badRaw), key("raw", dupRaw)}

	got := keptAtSync(t, e)
	for _, k := range held {
		if got[k] {
			t.Errorf("%s (a name Caddy refuses) is deployed", k)
		}
	}
	if !got[key("proxy", fine)] {
		t.Error("alice's fine proxy host is not deployed")
	}
	out := pushedRequests(t, e)
	for _, s := range []string{"203.0.113.51", "bad-target.example", "203.0.113.52", "dup-target.example", "203.0.113.53", "203.0.113.54"} {
		if strings.Contains(out, s) {
			t.Errorf("the sync pushed a held row (%s)", s)
		}
	}
	if !strings.Contains(out, "203.0.113.59") {
		t.Error("the sync did not push alice's fine proxy host")
	}
	acts := heldActivity(t, e)
	for _, k := range held {
		if acts[k] == "" {
			t.Errorf("no host_claim_held activity entry for %s", k)
		}
	}

	// Real Caddy: the config with the rows held validates; with them it
	// does not (so the hold is what keeps the server deploying).
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Skip("SKIPPED: no `caddy` binary on PATH, so `caddy validate` did not run")
	}
	proxies, redirs, raws, _, _ := e.s.serverResources(1)
	validate := func(routes []any) error {
		cfg := map[string]any{"admin": map[string]any{"disabled": true}, "apps": map[string]any{"http": map[string]any{"servers": map[string]any{
			"srv0": map[string]any{"listen": []any{":0"}, "routes": routes},
		}}}}
		raw, _ := json.Marshal(cfg)
		path := filepath.Join(t.TempDir(), "caddy.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "validate", "--config", path)
		cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+t.TempDir(), "XDG_CONFIG_HOME="+t.TempDir(), "HOME="+t.TempDir())
		if out, err := cmd.CombinedOutput(); err != nil {
			return &caddyValidateError{string(out)}
		}
		return nil
	}
	kp, kr, kraw := e.s.withoutForeignHostClaims(0, proxies, redirs, raws)
	if err := validate(e.s.buildMergedRoutes(kp, kr, kraw)); err != nil {
		t.Errorf("caddy validate of the config with the rows held: %v", err)
	}
	for _, c := range []struct {
		name    string
		proxies []models.ProxyHost
		redirs  []models.RedirectionHost
		raws    []models.RawRoute
	}{
		{"invalid punycode proxy", pick(proxies, badProxy), nil, nil},
		{"invalid punycode redirect", nil, pickR(redirs, badRedir), nil},
		{"repeated proxy", pick(proxies, dupProxy), nil, nil},
		{"repeated redirect", nil, pickR(redirs, dupRedir), nil},
		{"invalid punycode raw", nil, nil, pickRaw(raws, badRaw)},
		{"repeated raw", nil, nil, pickRaw(raws, dupRaw)},
	} {
		// The rows are built as an administrator's: the route builder's
		// own non-admin check (tenantRouteViolationG, which since T-1043
		// round 3 also refuses these names) would otherwise leave them out
		// as well, and the control would validate an empty config.
		for i := range c.proxies {
			c.proxies[i].OwnerID.Valid = false
		}
		for i := range c.redirs {
			c.redirs[i].OwnerID.Valid = false
		}
		for i := range c.raws {
			c.raws[i].OwnerID.Valid = false
		}
		routes := e.s.buildMergedRoutes(c.proxies, c.redirs, c.raws)
		if len(routes) == 0 {
			t.Fatalf("%s: no route was built, so the control would test nothing", c.name)
		}
		err := validate(routes)
		if err == nil || !(strings.Contains(err.Error(), "to ASCII") || strings.Contains(err.Error(), "repeated")) {
			t.Errorf("%s: caddy validate without the hold = %v, want Caddy to refuse it", c.name, err)
		}
	}
}

type caddyValidateError struct{ out string }

func (e *caddyValidateError) Error() string { return e.out }

func pick(list []models.ProxyHost, id int64) []models.ProxyHost {
	for _, p := range list {
		if p.ID == id {
			return []models.ProxyHost{p}
		}
	}
	return nil
}

func pickR(list []models.RedirectionHost, id int64) []models.RedirectionHost {
	for _, r := range list {
		if r.ID == id {
			return []models.RedirectionHost{r}
		}
	}
	return nil
}

func pickRaw(list []models.RawRoute, id int64) []models.RawRoute {
	for _, r := range list {
		if r.ID == id {
			return []models.RawRoute{r}
		}
	}
	return nil
}

// Between two non-admins' proxy hosts or redirects exactly one of two rows
// keeps a shared name, also when a proxy host and a redirect have one id.
func TestClaimOlderIsATotalOrder(t *testing.T) {
	rows := []hostClaim{{kind: claimProxy, id: 5}, {kind: claimRedirect, id: 5}, {kind: claimProxy, id: 4}, {kind: claimRedirect, id: 6}}
	for i, a := range rows {
		for j, b := range rows {
			if i == j {
				continue
			}
			if claimOlder(a, b) == claimOlder(b, a) {
				t.Errorf("claimOlder(%v, %v) = claimOlder(%v, %v) = %v; exactly one should keep the name", a, b, b, a, claimOlder(a, b))
			}
		}
	}
	if !claimOlder(hostClaim{kind: claimRedirect, id: 4}, hostClaim{kind: claimProxy, id: 5}) {
		t.Error("the lower id is not the older row")
	}
}
