// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #307 / PR #308, end to end: which internal-CA and DNS-01 automation
// policies a sync removes, against a fake Caddy that keeps its config.

// refusedDomain in a config makes policyFixture's Caddy refuse it.
const refusedDomain = "refused.example.test"

// policyFixtureETag: policyFixture's Caddy sends an ETag, as a real one does,
// so syncs replace the config with If-Match. Without one they use /load and
// the subtree writes; TestPolicyCleanupWithoutETag runs the tests that way.
var policyFixtureETag = true

// policyFixture is snap293Fixture (one proxy host, first.example.test) whose
// Caddy starts with the given automation policies and answers /adapt with
// adapted.
func policyFixture(t *testing.T, adapted string, policies ...map[string]any) *snap293Fixture {
	t.Helper()
	f := newSnap293Fixture(t)
	live := make([]any, len(policies))
	for i, p := range policies {
		live[i] = p
	}
	f.caddy.mu.Lock()
	f.caddy.live = map[string]any{"apps": map[string]any{"tls": map[string]any{"automation": map[string]any{"policies": live}}}}
	f.caddy.mu.Unlock()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refusal := http.StatusBadRequest // as /load; POST /config/ answers 500
		if policyFixtureETag && r.URL.Path == "/config/" {
			sum := sha256.Sum256([]byte(f.liveJSON()))
			tag := fmt.Sprintf(`"/config/ %x"`, sum[:8])
			if r.Method == http.MethodGet {
				w.Header().Set("ETag", tag)
			} else if r.Method == http.MethodPost {
				if r.Header.Get("If-Match") != tag {
					http.Error(w, "stale", http.StatusPreconditionFailed)
					return
				}
				refusal = http.StatusInternalServerError
				r.URL.Path = "/load" // a full replacement
			}
		}
		if r.URL.Path == "/load" {
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), refusedDomain) {
				http.Error(w, `{"error":"loading new config: refused row"}`, refusal)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(b))
		}
		if r.URL.Path == "/adapt" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"result":` + adapted + `}`))
			return
		}
		f.caddy.ServeHTTP(w, r)
	}))
	t.Cleanup(api.Close)
	srv, err := models.GetCaddyServer(f.s.DB, f.sid)
	if err != nil {
		t.Fatal(err)
	}
	srv.AdminURL = api.URL
	if err := models.UpdateCaddyServer(f.s.DB, srv); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *snap293Fixture) liveJSON() string {
	f.caddy.mu.Lock()
	defer f.caddy.mu.Unlock()
	return f.caddy.liveJSON()
}

// kindOf is the kind of the live policy that names domain, "" for none.
func (f *snap293Fixture) kindOf(domain string) string {
	f.caddy.mu.Lock()
	defer f.caddy.mu.Unlock()
	cfg, _ := f.caddy.live.(map[string]any)
	for _, p := range automationPoliciesOf(cfg) {
		m, _ := p.(map[string]any)
		subs, _ := m["subjects"].([]any)
		for _, s := range subs {
			if s == domain {
				return automationPolicyKind(m)
			}
		}
	}
	return ""
}

func (f *snap293Fixture) sync(t *testing.T) {
	t.Helper()
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
}

func (f *snap293Fixture) host(t *testing.T, domain string, internal bool) models.ProxyHost {
	t.Helper()
	p := models.ProxyHost{Domains: domain, ForwardScheme: "http", ForwardHost: "10.0.0.6", ForwardPort: 8081,
		Enabled: true, SSLEnabled: true, InternalTLS: internal}
	id, err := models.CreateProxyHost(f.s.DB, f.sid, 0, &p)
	if err != nil {
		t.Fatal(err)
	}
	p.ID = id
	return p
}

// cleanups are the details of the sync's cleanup entries, oldest first.
func (f *snap293Fixture) cleanups(t *testing.T) []string {
	t.Helper()
	all, err := models.ListActivity(f.s.DB, f.sid, 200)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := len(all) - 1; i >= 0; i-- {
		if all[i].Action == "sync_tls_policy_cleanup" {
			out = append(out, all[i].Detail)
		}
	}
	return out
}

// earlierSync leaves what a sync of an earlier version does: an activity
// entry, and no record.
func (f *snap293Fixture) earlierSync(t *testing.T) {
	t.Helper()
	if err := models.LogActivity(f.s.DB, f.sid, "system", "sync_applied", "", "proxies=1", true); err != nil {
		t.Fatal(err)
	}
}

func adaptedSite(domain, policy string) string {
	return `{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"match":[{"host":["` + domain +
		`"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.40:8080"}]}]}]}],"terminal":true}]}}},` +
		`"tls":{"automation":{"policies":[` + policy + `]}}}}`
}

func (f *snap293Fixture) pasteImport(t *testing.T, domain string) {
	t.Helper()
	form := url.Values{"caddyfile": {domain + " {\n reverse_proxy 203.0.113.40:8080\n}"}}
	w := httptest.NewRecorder()
	f.s.postCaddyfileImport(w, asUser(postForm(t, "/caddyfile-import", form), f.sid, f.admin, nil))
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "sync to Caddy failed") {
		t.Fatalf("import: %d %s", w.Code, excerpt(w.Body.String(), "rror"))
	}
}

const internalJSON = `{"subjects":["reused.example.test"],"issuers":[{"module":"internal"}]}`

// Upgrading: a domain that moved off an internal-CA host is cleaned up
// (#307); a DNS-01 policy is left alone. A Caddyfile import can have pushed it
// for a proxy host with no Managed DNS set, and removing it would only show
// when a renewal fails.
func TestUpgradeSyncCleansInternalNotDNS01(t *testing.T) {
	f := policyFixture(t, `{}`, internalPolicy("moved.example.test"), dns01Policy("imported.example.test"), internalPolicy("advanced.example.test"))
	f.host(t, "moved.example.test", false)
	f.host(t, "imported.example.test", false)
	f.earlierSync(t)
	for range 2 {
		f.sync(t)
	}
	if k := f.kindOf("moved.example.test"); k != "" {
		t.Errorf("stale internal-CA policy survived the upgrade sync: %q", k)
	}
	if k := f.kindOf("imported.example.test"); k != "dns01" {
		t.Errorf("imported DNS-01 policy = %q, want kept", k)
	}
	if k := f.kindOf("advanced.example.test"); k != "internal" {
		t.Errorf("policy of a domain that is no proxy host = %q, want kept", k)
	}
}

// A new install that adopts a running Caddy (Import from Caddy) never synced
// before, so nothing in the live config can be CaddyUI's: its `tls internal`
// sites must keep the internal CA.
func TestFirstSyncAfterAdoptingCaddyKeepsPolicies(t *testing.T) {
	f := policyFixture(t, `{}`, internalPolicy("adopted.example.test"), dns01Policy("adopted-dns.example.test"))
	f.host(t, "adopted.example.test", false)
	f.host(t, "adopted-dns.example.test", false)
	for range 2 {
		f.sync(t)
	}
	if a, b := f.kindOf("adopted.example.test"), f.kindOf("adopted-dns.example.test"); a != "internal" || b != "dns01" {
		t.Errorf("adopted policies = %q, %q, want kept", a, b)
	}
}

// Deleting an internal-CA host and importing its domain again with
// `tls internal`: the import's own sync drops the old host's subject from the
// record before the policy is pushed, so later syncs keep the imported one.
func TestImportReusingInternalDomainKeepsPolicy(t *testing.T) {
	for _, synced := range []bool{true, false} { // whether the delete was synced before the import
		t.Run(strconv.FormatBool(synced), func(t *testing.T) {
			f := policyFixture(t, adaptedSite("reused.example.test", internalJSON))
			old := f.host(t, "reused.example.test", true)
			f.sync(t)
			if k := f.kindOf("reused.example.test"); k != "internal" {
				t.Fatalf("setup: policy = %q", k)
			}
			if err := models.DeleteProxyHost(f.s.DB, old.ID); err != nil {
				t.Fatal(err)
			}
			if synced {
				f.sync(t)
				if k := f.kindOf("reused.example.test"); k != "" {
					t.Fatalf("deleted host's policy survived: %q", k)
				}
			}
			f.pasteImport(t, "reused.example.test")
			if k := f.kindOf("reused.example.test"); k != "internal" {
				t.Fatalf("import did not push its policy: %q", k)
			}
			for range 2 {
				f.sync(t)
			}
			if k := f.kindOf("reused.example.test"); k != "internal" {
				t.Errorf("imported policy lost on a later sync: %q", k)
			}
		})
	}
}

// Each cleanup is one Activity Log entry naming the domains, whether the save
// preview or the sync removed them, and a sync with nothing to remove adds none.
func TestPolicyCleanupIsLogged(t *testing.T) {
	const prefix = "removed from certificate policies no host uses any more: "
	t.Run("upgrade sync", func(t *testing.T) {
		f := policyFixture(t, `{}`, internalPolicy("b.example.test", "a.example.test", "keep.example.test"))
		f.host(t, "a.example.test, b.example.test", false)
		f.host(t, "keep.example.test", true)
		f.earlierSync(t)
		for range 3 {
			f.sync(t)
		}
		if got := f.cleanups(t); len(got) != 1 || got[0] != prefix+"internal CA: a.example.test, b.example.test" {
			t.Errorf("cleanup entries = %q", got)
		}
	})
	t.Run("host deleted", func(t *testing.T) {
		f := policyFixture(t, `{}`)
		p := f.host(t, "gone.example.test", true)
		f.sync(t)
		if err := models.DeleteProxyHost(f.s.DB, p.ID); err != nil {
			t.Fatal(err)
		}
		f.sync(t)
		f.sync(t)
		if got := f.cleanups(t); len(got) != 1 || got[0] != prefix+"internal CA: gone.example.test" {
			t.Errorf("cleanup entries = %q", got)
		}
	})
	t.Run("internal CA turned off on the form", func(t *testing.T) {
		f := policyFixture(t, `{}`)
		p := f.host(t, "edit.example.test", true)
		f.sync(t)
		id := strconv.FormatInt(p.ID, 10)
		form := url.Values{"domains": {"edit.example.test"}, "forward_scheme": {"http"}, "forward_host": {"10.0.0.6"},
			"forward_port": {"8081"}, "enabled": {"on"}, "ssl_enabled": {"on"}}
		w := httptest.NewRecorder()
		f.s.updateProxyHost(w, withChiURLParam(asUser(postForm(t, "/proxy-hosts/"+id, form), f.sid, f.admin, nil), "id", id))
		if w.Code != http.StatusSeeOther {
			t.Fatalf("save: %d %s", w.Code, excerpt(w.Body.String(), "rror"))
		}
		if k := f.kindOf("edit.example.test"); k != "" {
			t.Errorf("policy = %q, want removed", k)
		}
		if got := f.cleanups(t); len(got) != 1 || got[0] != prefix+"internal CA: edit.example.test" {
			t.Errorf("cleanup entries = %q", got)
		}
	})
}

func TestPolicyCleanupLogIsCapped(t *testing.T) {
	f := policyFixture(t, `{}`)
	var names []string
	for i := range maxLoggedPolicySubjects + 7 {
		names = append(names, "h"+strconv.Itoa(1000+i)+".example.test")
	}
	f.s.logAutomationPolicyCleanup(f.sid, automationSubjects{"internal": names, "dns01": {"d.example.test"}})
	got := f.cleanups(t)
	if len(got) != 1 || !strings.Contains(got[0], "h1049.example.test and 7 more; DNS-01: d.example.test") || strings.Contains(got[0], "h1050") {
		t.Errorf("cleanup entries = %q", got)
	}
}

// Caddy refuses a non-admin's row, so the sync runs isolation trials, which
// already remove the stale policy from the live config. The final run still
// has to record and log it.
func TestPolicyCleanupDuringIsolation(t *testing.T) {
	f := policyFixture(t, `{}`, internalPolicy("moved.example.test"))
	f.host(t, "moved.example.test", false)
	f.earlierSync(t)
	tenant, err := models.CreateUser(f.s.DB, "tenant@example.test", "x", "Tenant", models.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateProxyHost(f.s.DB, f.sid, tenant, &models.ProxyHost{Domains: refusedDomain, ForwardScheme: "http",
		ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true, SSLEnabled: true}); err != nil {
		t.Fatal(err)
	}
	f.sync(t)
	w := f.s.syncWarningFor(f.sid)
	if w == nil || len(w.Skipped) != 1 || w.Skipped[0].Why != caddy.GuardSkipCaddyRefused {
		t.Fatalf("setup: the sync did not isolate the refused row: %+v", w)
	}
	if k := f.kindOf("moved.example.test"); k != "" {
		t.Errorf("stale policy = %q, want removed", k)
	}
	if got := f.cleanups(t); len(got) != 1 || !strings.HasSuffix(got[0], "internal CA: moved.example.test") {
		t.Errorf("cleanup entries = %q", got)
	}
}

func TestDeletingServerForgetsPolicyRecord(t *testing.T) {
	f := policyFixture(t, `{}`)
	other, err := models.CreateCaddyServer(f.s.DB, &models.CaddyServer{Name: "other", AdminURL: "http://192.0.2.1:2019", Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	f.s.recordAutomationPolicySubjectsWritten(other, []map[string]any{internalPolicy("a.example.test")})
	id := strconv.FormatInt(other, 10)
	w := httptest.NewRecorder()
	f.s.deleteServer(w, withChiURLParam(asUser(postForm(t, "/servers/"+id+"/delete", url.Values{}), f.sid, f.admin, nil), "id", id))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("delete server: %d", w.Code)
	}
	if _, ok := f.s.automationPolicySubjectsWritten(other); ok {
		t.Error("the deleted server's record is still stored")
	}
}

// Upgrading leaves a redirection's policy alone: a Caddyfile import can have
// pushed it, and a redirection has no Internal CA setting to keep it with.
func TestUpgradeSyncKeepsRedirectionPolicy(t *testing.T) {
	f := policyFixture(t, `{}`, internalPolicy("redir.example.test"))
	if _, err := models.CreateRedirectionHost(f.s.DB, f.sid, 0, &models.RedirectionHost{Domains: "redir.example.test", ForwardScheme: "https",
		ForwardDomain: "to.example.test", ForwardHTTPCode: 301, Enabled: true, SSLEnabled: true}); err != nil {
		t.Fatal(err)
	}
	f.earlierSync(t)
	f.sync(t)
	if k := f.kindOf("redir.example.test"); k != "internal" {
		t.Errorf("policy = %q, want kept", k)
	}
}

// Post-apply checks that fail roll Caddy back, stale policy included. It must
// still be known as CaddyUI's, so the next good sync removes it.
func TestPolicyCleanupSurvivesRollback(t *testing.T) {
	f := policyFixture(t, `{}`, internalPolicy("moved.example.test"))
	f.host(t, "moved.example.test", false)
	f.earlierSync(t)
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer broken.Close()
	checked := models.ProxyHost{Domains: hostportOf(t, broken.URL), ForwardScheme: "http", ForwardHost: "10.0.0.7", ForwardPort: 80, Enabled: true,
		Expectations: `[{"label":"home","method":"GET","scheme":"http","path":"/","expect_status":200}]`}
	id, err := models.CreateProxyHost(f.s.DB, f.sid, 0, &checked)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err == nil {
		t.Fatal("setup: the post-apply check did not fail the sync")
	}
	if k := f.kindOf("moved.example.test"); k != "internal" {
		t.Fatalf("setup: not rolled back, policy = %q", k)
	}
	f.s.clearSyncHold(f.sid)
	if err := models.DeleteProxyHost(f.s.DB, id); err != nil {
		t.Fatal(err)
	}
	f.sync(t)
	if k := f.kindOf("moved.example.test"); k != "" {
		t.Errorf("stale policy = %q after re-applying, want removed", k)
	}
}

// A record that cannot be read is not an upgrade: nothing is removed.
func TestUnreadablePolicyRecordRemovesNothing(t *testing.T) {
	f := policyFixture(t, `{}`, internalPolicy("imported.example.test"))
	f.host(t, "imported.example.test", false)
	f.earlierSync(t)
	if err := models.SetSetting(f.s.DB, automationPolicySubjectsWrittenKey(f.sid), `{"internal":`); err != nil {
		t.Fatal(err)
	}
	f.sync(t)
	f.sync(t)
	if k := f.kindOf("imported.example.test"); k != "internal" {
		t.Errorf("policy = %q, want kept", k)
	}
}

// A host that still uses Managed DNS keeps its DNS-01 policy while the
// provider's credentials are missing, and loses it once it stops using it.
func TestMissingDNSCredentialsKeepPolicy(t *testing.T) {
	f := policyFixture(t, `{}`)
	set := func(v string) {
		if err := models.SetSetting(f.s.DB, "cf_api_token", v); err != nil {
			t.Fatal(err)
		}
	}
	set("token")
	p := models.ProxyHost{Domains: "*.wild.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.6", ForwardPort: 8081,
		Enabled: true, SSLEnabled: true, DNSProvider: "cloudflare", DNSZoneID: "z", DNSZoneName: "example.test"}
	id, err := models.CreateProxyHost(f.s.DB, f.sid, 0, &p)
	if err != nil {
		t.Fatal(err)
	}
	f.sync(t)
	if k := f.kindOf("*.wild.example.test"); k != "dns01" {
		t.Fatalf("setup: policy = %q", k)
	}
	set("")
	f.sync(t)
	f.sync(t)
	if k := f.kindOf("*.wild.example.test"); k != "dns01" {
		t.Errorf("policy = %q while the credentials are missing, want kept", k)
	}
	if got := f.cleanups(t); len(got) != 0 {
		t.Errorf("cleanup entries = %q, want none", got)
	}
	if err := models.DeleteProxyHost(f.s.DB, id); err != nil {
		t.Fatal(err)
	}
	f.sync(t)
	if k := f.kindOf("*.wild.example.test"); k != "" {
		t.Errorf("policy = %q after the host is gone, want removed", k)
	}
}

// Caddy treats "subjects": [] as a catch-all, so it stays.
func TestMergeAutomationPoliciesKeepsEmptySubjectsCatchAll(t *testing.T) {
	all := map[string]any{"subjects": []any{}, "issuers": []any{map[string]any{"module": "acme", "email": "a@example.test"}}}
	if got := mergeAutomationPoliciesMode([]any{all}, nil, automationSubjects{}); len(got) != 1 {
		t.Errorf("policies = %#v, want the catch-all kept", got)
	}
}

func TestPolicyCleanupWithoutETag(t *testing.T) {
	policyFixtureETag = false
	defer func() { policyFixtureETag = true }()
	for name, test := range map[string]func(*testing.T){
		"upgrade":             TestUpgradeSyncCleansInternalNotDNS01,
		"adopted":             TestFirstSyncAfterAdoptingCaddyKeepsPolicies,
		"import":              TestImportReusingInternalDomainKeepsPolicy,
		"logged":              TestPolicyCleanupIsLogged,
		"isolation":           TestPolicyCleanupDuringIsolation,
		"rollback":            TestPolicyCleanupSurvivesRollback,
		"unreadable record":   TestUnreadablePolicyRecordRemovesNothing,
		"missing credentials": TestMissingDNSCredentialsKeepPolicy,
	} {
		t.Run(name, test)
	}
}
