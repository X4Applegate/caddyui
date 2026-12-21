// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// v2.78.2: client certificate CA files (client_auth_ca_files) are paths
// Caddy reads from its own filesystem. A non-admin account may not choose
// them; on its hosts only the list an administrator approved is deployed.

const (
	tcaApproved = "/etc/caddy/tls/clients-ca.pem"
	tcaProbe    = "/etc/caddy-ui-probe/secret.pem"
)

func tcaApproval(t *testing.T, e *secEnv, id int64) (files, approved string) {
	t.Helper()
	if err := e.db.QueryRow(`SELECT client_auth_ca_files, client_auth_ca_files_approved FROM proxy_hosts WHERE id = ?`, id).Scan(&files, &approved); err != nil {
		t.Fatal(err)
	}
	return files, approved
}

func tcaHostID(t *testing.T, e *secEnv, domain string) int64 {
	t.Helper()
	var id int64
	if err := e.db.QueryRow(`SELECT id FROM proxy_hosts WHERE domains = ?`, domain).Scan(&id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0
		}
		t.Fatal(err)
	}
	return id
}

func tcaNewHostForm(domain string, extra url.Values) url.Values {
	v := url.Values{"domains": {domain}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.9"}, "forward_port": {"80"}, "enabled": {"on"}}
	for k, vs := range extra {
		v[k] = vs
	}
	return v
}

// tcaEditForm is the edit form of host id as who sees it, with set on top.
func tcaEditForm(t *testing.T, e *secEnv, who string, id int64, set url.Values) url.Values {
	t.Helper()
	rec := e.do(t, who, http.MethodGet, fmt.Sprintf("/proxy-hosts/%d/edit", id), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET edit as %s: %d", who, rec.Code)
	}
	return withValues(submission(renderedFormControls(t, rec.Body.String(), "proxy-host-form")), set)
}

// tcaAliceHostApproved is a host owned by alice whose CA files an
// administrator set through the form.
func tcaAliceHostApproved(t *testing.T, e *secEnv, domain string) int64 {
	t.Helper()
	rec := e.do(t, "admin", http.MethodPost, "/proxy-hosts", tcaNewHostForm(domain, url.Values{
		"owner_id": {fmt.Sprint(e.ids["alice"])}, "client_auth_mode": {"require_and_verify"}, "client_auth_ca_files": {tcaApproved}}))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("admin create: %d %s", rec.Code, rec.Body.String())
	}
	id := tcaHostID(t, e, domain)
	if files, approved := tcaApproval(t, e, id); files != tcaApproved || approved != tcaApproved {
		t.Fatalf("admin-set CA files = %q approved %q", files, approved)
	}
	return id
}

func TestClientAuthCAFormCreate(t *testing.T) {
	e := newSecEnv(t)
	rec := e.do(t, "alice", http.MethodPost, "/proxy-hosts", tcaNewHostForm("mtls.alice.test", url.Values{
		"client_auth_mode": {"require_and_verify"}, "client_auth_ca_files": {tcaProbe}}))
	if id := tcaHostID(t, e, "mtls.alice.test"); id != 0 {
		t.Fatalf("a non-admin created a host with CA files of its choice (%d)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), tenantClientAuthCAReason) {
		t.Errorf("refusal does not say why: %s", rec.Body.String())
	}
	// Without CA files (a non-verifying mode), the same account may.
	e.do(t, "alice", http.MethodPost, "/proxy-hosts", tcaNewHostForm("req.alice.test", url.Values{"client_auth_mode": {"request"}}))
	if tcaHostID(t, e, "req.alice.test") == 0 {
		t.Error("a non-admin could not create a host with client_auth_mode request and no CA files")
	}
	// An administrator may, and the save approves the list.
	rec = e.do(t, "admin", http.MethodPost, "/proxy-hosts", tcaNewHostForm("mtls.admin.test", url.Values{
		"client_auth_mode": {"require_and_verify"}, "client_auth_ca_files": {tcaApproved + "\n/etc/caddy/tls/second.pem"}}))
	id := tcaHostID(t, e, "mtls.admin.test")
	if id == 0 {
		t.Fatalf("admin create: %d %s", rec.Code, rec.Body.String())
	}
	if _, approved := tcaApproval(t, e, id); approved != tcaApproved+"\n/etc/caddy/tls/second.pem" {
		t.Errorf("admin save approved %q", approved)
	}
}

func TestClientAuthCAFormUpdate(t *testing.T) {
	e := newSecEnv(t)
	id := tcaAliceHostApproved(t, e, "kept.alice.test")

	// Alice's edit page shows the list read-only, and saving the page as it
	// is keeps it.
	page := e.do(t, "alice", http.MethodGet, fmt.Sprintf("/proxy-hosts/%d/edit", id), nil).Body.String()
	if !strings.Contains(page, "data-client-auth-ca-readonly") {
		t.Error("a non-admin's edit page does not show the CA files read-only")
	}
	rec := e.do(t, "alice", http.MethodPost, fmt.Sprintf("/proxy-hosts/%d", id), tcaEditForm(t, e, "alice", id, url.Values{"notes": {"edited"}}))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("a non-admin's save that keeps the approved CA files: %d %s", rec.Code, rec.Body.String())
	}
	if files, approved := tcaApproval(t, e, id); files != tcaApproved || approved != tcaApproved {
		t.Errorf("after alice's save: files %q approved %q", files, approved)
	}

	// Any other list is refused and nothing changes.
	for _, files := range []string{tcaProbe, tcaApproved + "\n" + tcaProbe} {
		rec = e.do(t, "alice", http.MethodPost, fmt.Sprintf("/proxy-hosts/%d", id), tcaEditForm(t, e, "alice", id, url.Values{"client_auth_ca_files": {files}}))
		if !strings.Contains(rec.Body.String(), tenantClientAuthCAReason) {
			t.Errorf("change to %q not refused: %d", files, rec.Code)
		}
		if got, approved := tcaApproval(t, e, id); got != tcaApproved || approved != tcaApproved {
			t.Errorf("after a refused save: files %q approved %q", got, approved)
		}
	}

	// Turning client certificate authentication off is allowed.
	rec = e.do(t, "alice", http.MethodPost, fmt.Sprintf("/proxy-hosts/%d", id), tcaEditForm(t, e, "alice", id, url.Values{"client_auth_mode": {""}}))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("turning mTLS off: %d %s", rec.Code, rec.Body.String())
	}
	if files, _ := tcaApproval(t, e, id); files != "" {
		t.Errorf("mTLS off kept files %q", files)
	}
	// With none approved, the new-host page offers no CA files field.
	if body := e.do(t, "alice", http.MethodGet, "/proxy-hosts/new", nil).Body.String(); strings.Contains(body, `name="client_auth_ca_files"`) || !strings.Contains(body, "data-client-auth-ca-admin-only") {
		t.Error("the new-host page offers a non-admin the CA files field")
	}
	// An administrator still has it.
	if body := e.do(t, "admin", http.MethodGet, "/proxy-hosts/new", nil).Body.String(); !strings.Contains(body, `name="client_auth_ca_files"`) {
		t.Error("an administrator's new-host page has no CA files field")
	}
}

func TestClientAuthCARESTAPI(t *testing.T) {
	e := newSecEnv(t)
	create := map[string]any{"domains": "api.alice.test", "forward_scheme": "http", "forward_host": "203.0.113.9", "forward_port": 80, "enabled": true,
		"client_auth_mode": "require_and_verify", "client_auth_ca_files": tcaProbe}
	if rec := e.json(t, "alice", http.MethodPost, "/api/v1/proxy-hosts", create); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), tenantClientAuthCAReason) {
		t.Errorf("REST create with CA files as a non-admin -> %d %s", rec.Code, rec.Body.String())
	}
	if tcaHostID(t, e, "api.alice.test") != 0 {
		t.Fatal("REST create stored the host")
	}

	id := tcaAliceHostApproved(t, e, "api2.alice.test")
	for _, files := range []string{tcaProbe, tcaApproved + "," + tcaProbe} {
		rec := e.json(t, "alice", http.MethodPut, fmt.Sprintf("/api/v1/proxy-hosts/%d", id), map[string]any{"client_auth_ca_files": files})
		if rec.Code != http.StatusForbidden {
			t.Errorf("REST update to %q -> %d %s", files, rec.Code, rec.Body.String())
		}
	}
	if files, _ := tcaApproval(t, e, id); files != tcaApproved {
		t.Errorf("REST update changed the files to %q", files)
	}
	// An update of another field keeps the approved list.
	if rec := e.json(t, "alice", http.MethodPut, fmt.Sprintf("/api/v1/proxy-hosts/%d", id), map[string]any{"notes": "x"}); rec.Code != http.StatusOK {
		t.Errorf("REST update of notes -> %d %s", rec.Code, rec.Body.String())
	}
	// The administrator may change the list; that approves it.
	if rec := e.json(t, "admin", http.MethodPut, fmt.Sprintf("/api/v1/proxy-hosts/%d", id), map[string]any{"client_auth_ca_files": "/etc/caddy/tls/new.pem"}); rec.Code != http.StatusOK {
		t.Fatalf("admin REST update -> %d %s", rec.Code, rec.Body.String())
	}
	if files, approved := tcaApproval(t, e, id); files != "/etc/caddy/tls/new.pem" || approved != files {
		t.Errorf("after the admin's update: files %q approved %q", files, approved)
	}
}

func TestClientAuthCAImportJSON(t *testing.T) {
	e := newSecEnv(t)
	body, ct := multipartUpload(t, "config_file", `{"Domains":"imp.alice.test","ForwardScheme":"http","ForwardHost":"203.0.113.9","ForwardPort":80,
		"ClientAuthMode":"require_and_verify","ClientAuthCAFiles":"`+tcaProbe+`","ClientAuthCAFilesApproved":"`+tcaProbe+`"}`)
	req := httptest.NewRequest(http.MethodPost, "/proxy-hosts/import", body)
	req.Header.Set("Content-Type", ct)
	e.attachSession(req, "alice")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), tenantClientAuthCAReason) || tcaHostID(t, e, "imp.alice.test") != 0 {
		t.Errorf("a non-admin imported a host with CA files: %d %s", rec.Code, rec.Body.String())
	}
}

func TestClientAuthCAProxyDefaults(t *testing.T) {
	e := newSecEnv(t)
	e.setDefaults(t, url.Values{"client_auth_mode": {"require_and_verify"}, "client_auth_ca_files": {tcaApproved}})
	// A non-admin's REST create takes the CA files from the defaults, an
	// administrator's choice, and they are approved.
	rec := e.json(t, "alice", http.MethodPost, "/api/v1/proxy-hosts", map[string]any{"domains": "def.alice.test", "forward_scheme": "http", "forward_host": "203.0.113.9", "forward_port": 80, "enabled": true})
	if rec.Code != http.StatusCreated {
		t.Fatalf("REST create with defaults -> %d %s", rec.Code, rec.Body.String())
	}
	id := tcaHostID(t, e, "def.alice.test")
	if files, approved := tcaApproval(t, e, id); files != tcaApproved || approved != tcaApproved {
		t.Errorf("defaults: files %q approved %q", files, approved)
	}
	// The defaults do not approve anything else.
	rec = e.json(t, "alice", http.MethodPost, "/api/v1/proxy-hosts", map[string]any{"domains": "def2.alice.test", "forward_scheme": "http", "forward_host": "203.0.113.9", "forward_port": 80, "enabled": true,
		"client_auth_ca_files": tcaProbe})
	if rec.Code != http.StatusForbidden {
		t.Errorf("REST create with other CA files than the defaults -> %d %s", rec.Code, rec.Body.String())
	}
	// The form create prefilled from the defaults is accepted too.
	page := e.do(t, "alice", http.MethodGet, "/proxy-hosts/new", nil).Body.String()
	form := withValues(submission(renderedFormControls(t, page, "proxy-host-form")), tcaNewHostForm("def3.alice.test", nil))
	if rec := e.do(t, "alice", http.MethodPost, "/proxy-hosts", form); rec.Code != http.StatusSeeOther {
		t.Fatalf("form create from the defaults: %d %s", rec.Code, rec.Body.String())
	}
	if _, approved := tcaApproval(t, e, tcaHostID(t, e, "def3.alice.test")); approved != tcaApproved {
		t.Errorf("form create from the defaults: approved %q", approved)
	}
}

// "Apply defaults" holds a tenant's host to the tenant's rules, except that
// the CA files the defaults set are an administrator's choice.
func TestClientAuthCAApplyDefaultsApproves(t *testing.T) {
	e := newSecEnv(t)
	id, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &models.ProxyHost{Domains: "apply.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	e.setDefaults(t, url.Values{"client_auth_mode": {"require_and_verify"}, "client_auth_ca_files": {tcaApproved}})
	plans := e.s.planProxyDefaults(httptest.NewRequest(http.MethodGet, "/", nil), &models.User{ID: e.ids["admin"], Role: models.RoleAdmin}, 1, []int64{id}, loadProxyDefaults(e.db), []string{"ClientAuthMode", "ClientAuthCAFiles"})
	if len(plans) != 1 || plans[0].Skip != "" || !plans[0].Ready() {
		t.Fatalf("plan: %+v", plans)
	}
	e.s.saveProxyDefaultsHost(httptest.NewRequest(http.MethodGet, "/", nil), plans[0])
	if !plans[0].Applied {
		t.Fatalf("not applied: %q", plans[0].Skip)
	}
	if files, approved := tcaApproval(t, e, id); files != tcaApproved || approved != tcaApproved {
		t.Errorf("apply defaults: files %q approved %q", files, approved)
	}
}

func TestClientAuthCAClone(t *testing.T) {
	e := newSecEnv(t)
	id := tcaAliceHostApproved(t, e, "clone.alice.test")
	if rec := e.do(t, "alice", http.MethodPost, fmt.Sprintf("/proxy-hosts/%d/clone", id), url.Values{}); rec.Code != http.StatusSeeOther {
		t.Fatalf("clone: %d %s", rec.Code, rec.Body.String())
	}
	cid := tcaHostID(t, e, "clone.alice.test (copy)")
	if files, approved := tcaApproval(t, e, cid); files != tcaApproved || approved != tcaApproved {
		t.Errorf("clone: files %q approved %q", files, approved)
	}
	// A clone of a host whose files nobody approved approves nothing.
	raw, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &models.ProxyHost{Domains: "legacy.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80,
		ClientAuthMode: "require_and_verify", ClientAuthCAFiles: tcaProbe})
	if err != nil {
		t.Fatal(err)
	}
	e.do(t, "alice", http.MethodPost, fmt.Sprintf("/proxy-hosts/%d/clone", raw), url.Values{})
	if _, approved := tcaApproval(t, e, tcaHostID(t, e, "legacy.alice.test (copy)")); approved != "" {
		t.Errorf("clone of an unapproved host approved %q", approved)
	}
}

// A copy deployed to another server keeps the source's approval.
func TestClientAuthCAFleetCopy(t *testing.T) {
	e := fleetEnv(t)
	rec := e.do(t, "admin", http.MethodPost, "/proxy-hosts", tcaNewHostForm("fleet.alice.test", url.Values{"deploy_to": {"2"},
		"owner_id": {fmt.Sprint(e.ids["alice"])}, "client_auth_mode": {"require_and_verify"}, "client_auth_ca_files": {tcaApproved}}))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("admin create: %d %s", rec.Code, rec.Body.String())
	}
	var files, approved string
	if err := e.db.QueryRow(`SELECT client_auth_ca_files, client_auth_ca_files_approved FROM proxy_hosts WHERE server_id = 2 AND domains = 'fleet.alice.test'`).Scan(&files, &approved); err != nil {
		t.Fatal(err)
	}
	if files != tcaApproved || approved != tcaApproved {
		t.Errorf("fleet copy: files %q approved %q", files, approved)
	}
}

// Sync and preview leave out a non-admin's host whose CA files nobody
// approved (a row stored by an earlier version), note it once in the
// Activity Log, and deploy it again once an administrator approves them.
func TestClientAuthCASyncHoldsUnapproved(t *testing.T) {
	e := newSecEnv(t)
	held, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &models.ProxyHost{Domains: "held.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true,
		SSLEnabled: true, ClientAuthMode: "require_and_verify", ClientAuthCAFiles: tcaProbe})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateProxyHost(e.db, 1, 0, &models.ProxyHost{Domains: "admin.example.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true,
		SSLEnabled: true, ClientAuthMode: "require_and_verify", ClientAuthCAFiles: "/etc/caddy/tls/admin-ca.pem"}); err != nil {
		t.Fatal(err)
	}
	if _, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &models.ProxyHost{Domains: "plain.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true}); err != nil {
		t.Fatal(err)
	}

	proxies, _, _, _, _ := e.s.serverResources(1)
	kept := e.s.withoutUnapprovedClientAuthCA(0, proxies)
	names := map[string]bool{}
	for _, p := range kept {
		names[p.Domains] = true
	}
	if names["held.alice.test"] || !names["admin.example.test"] || !names["plain.alice.test"] {
		t.Errorf("preview kept %v", names)
	}

	sync := func() string {
		e.mu.Lock()
		e.reqs = nil
		e.mu.Unlock()
		if err := e.s.syncCaddy(1, false); err != nil {
			t.Fatalf("sync: %v", err)
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		return strings.Join(e.reqs, "\n")
	}
	pushed := sync()
	if strings.Contains(pushed, tcaProbe) || strings.Contains(pushed, "held.alice.test") {
		t.Error("the sync pushed the held host or its CA files")
	}
	if !strings.Contains(pushed, "/etc/caddy/tls/admin-ca.pem") {
		t.Error("the administrator's host lost its CA files (control)")
	}
	sync()
	var n int
	_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'tenant_route_skipped' AND target = ? AND detail LIKE '%client certificate CA files%'`, fmt.Sprintf("proxy:%d", held)).Scan(&n)
	if n != 1 {
		t.Errorf("Activity Log entries for the held host = %d, want 1", n)
	}

	if err := models.SetProxyHostClientAuthCAApproved(e.db, held, tcaProbe); err != nil {
		t.Fatal(err)
	}
	if pushed := sync(); !strings.Contains(pushed, tcaProbe) {
		t.Error("an approved host was not deployed")
	}
}

func TestClientAuthCAApprovedMatch(t *testing.T) {
	for _, c := range []struct {
		files, approved string
		want            bool
	}{
		{"", "", true},
		{" \n ", "", true},
		{"/a.pem", "", false},
		{"/a.pem", "/a.pem", true},
		{"/a.pem\n/b.pem", "/a.pem,/b.pem", true},
		{" /a.pem ,\r\n/b.pem", "/a.pem\n/b.pem", true},
		{"/a.pem\n/b.pem", "/a.pem", false},
		{"/b.pem\n/a.pem", "/a.pem\n/b.pem", false},
	} {
		p := models.ProxyHost{ClientAuthCAFiles: c.files, ClientAuthCAFilesApproved: c.approved}
		if got := p.ClientAuthCAFilesApprovedMatch(); got != c.want {
			t.Errorf("files %q approved %q: %v, want %v", c.files, c.approved, got, c.want)
		}
	}
}

// Turning client certificate authentication off keeps the approval, so the
// approved list can be turned on again; an import of the defaults' list is
// approved like the form's.
func TestClientAuthCAOffAndOnAgain(t *testing.T) {
	e := newSecEnv(t)
	id := tcaAliceHostApproved(t, e, "onoff.alice.test")
	path := fmt.Sprintf("/api/v1/proxy-hosts/%d", id)
	if rec := e.json(t, "alice", http.MethodPut, path, map[string]any{"client_auth_mode": "off"}); rec.Code != http.StatusOK {
		t.Fatalf("off -> %d %s", rec.Code, rec.Body.String())
	}
	if files, approved := tcaApproval(t, e, id); files != "" || approved != tcaApproved {
		t.Fatalf("after off: files %q approved %q", files, approved)
	}
	// The edit page still shows the approved list, read-only.
	if page := e.do(t, "alice", http.MethodGet, path[len("/api/v1"):]+"/edit", nil).Body.String(); !strings.Contains(page, "data-client-auth-ca-readonly") {
		t.Error("after off, the edit page does not offer the approved list")
	}
	if rec := e.json(t, "alice", http.MethodPut, path, map[string]any{"client_auth_mode": "require_and_verify", "client_auth_ca_files": tcaApproved}); rec.Code != http.StatusOK {
		t.Fatalf("on again -> %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.json(t, "alice", http.MethodPut, path, map[string]any{"client_auth_ca_files": tcaProbe}); rec.Code != http.StatusForbidden {
		t.Errorf("other list after on again -> %d", rec.Code)
	}

	e.setDefaults(t, url.Values{"client_auth_mode": {"require_and_verify"}, "client_auth_ca_files": {tcaApproved}})
	body, ct := multipartUpload(t, "config_file", `{"Domains":"imp2.alice.test","ForwardScheme":"http","ForwardHost":"203.0.113.9","ForwardPort":80,
		"ClientAuthMode":"require_and_verify","ClientAuthCAFiles":"`+tcaApproved+`"}`)
	req := httptest.NewRequest(http.MethodPost, "/proxy-hosts/import", body)
	req.Header.Set("Content-Type", ct)
	e.attachSession(req, "alice")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("import of the defaults' list -> %d %s", rec.Code, rec.Body.String())
	}
	if _, approved := tcaApproval(t, e, tcaHostID(t, e, "imp2.alice.test")); approved != tcaApproved {
		t.Errorf("import of the defaults' list: approved %q", approved)
	}
}

// A legacy host's edit page tells a non-admin why it is held.
func TestClientAuthCAUnapprovedNotice(t *testing.T) {
	e := newSecEnv(t)
	id, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &models.ProxyHost{Domains: "old.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true,
		ClientAuthMode: "require_and_verify", ClientAuthCAFiles: tcaProbe})
	if err != nil {
		t.Fatal(err)
	}
	page := e.do(t, "alice", http.MethodGet, fmt.Sprintf("/proxy-hosts/%d/edit", id), nil).Body.String()
	if !strings.Contains(page, "data-client-auth-ca-unapproved") || strings.Contains(page, tcaProbe) {
		t.Error("a held host's page does not explain it, or shows the unapproved list as kept")
	}
}

// Caddy reads trusted_ca_cert_file and trusted_leaf_cert_file while it
// adapts a Caddyfile, so a non-admin's text may not name them: it never
// reaches Caddy's /adapt.
func TestClientAuthCATenantTextFileRead(t *testing.T) {
	e := newSecEnv(t)
	for _, text := range []string{
		"tls {\n\tclient_auth {\n\t\ttrusted_ca_cert_file " + tcaProbe + "\n\t}\n}",
		"tls {\n\tclient_auth {\n\t\t\"trusted_leaf_cert_file\" /dev/zero\n\t}\n}",
	} {
		if why := e.s.tenantOwnTextViolation(text); !strings.Contains(why, "admin-only") {
			t.Errorf("%q: %q", text, why)
		}
	}
	if why := e.s.tenantOwnTextViolation("header X-Note trusted_ca_cert\n"); why != "" {
		t.Errorf("an unrelated word was refused: %q", why)
	}
	e.mu.Lock()
	e.reqs = nil
	e.mu.Unlock()
	src := "x.alice.test {\n\ttls {\n\t\tclient_auth {\n\t\t\ttrusted_ca_cert_file " + tcaProbe + "\n\t\t}\n\t}\n\treverse_proxy 203.0.113.9:80\n}\n"
	const refusal = "trusted_ca_cert_file and trusted_leaf_cert_file read files"
	if rec := e.do(t, "alice", http.MethodPost, "/raw-routes", url.Values{"label": {"r"}, "caddyfile_src": {src}, "enabled": {"on"}}); !strings.Contains(rec.Body.String(), refusal) {
		t.Errorf("raw route save not refused for the file read: %d", rec.Code)
	}
	if rec := e.do(t, "alice", http.MethodPost, "/api/raw-routes/validate", url.Values{"caddyfile_src": {src}}); !strings.Contains(rec.Body.String(), refusal) {
		t.Errorf("raw route validate not refused for the file read: %d %s", rec.Code, rec.Body.String())
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, req := range e.reqs {
		if strings.Contains(req, "trusted_ca_cert_file") {
			t.Errorf("a non-admin's text reached Caddy: %.120s", req)
		}
	}
}

// An administrator's save that leaves an unapproved list as it was does not
// approve it; ticking the box, changing the list or sending it over REST does.
func TestClientAuthCAAdminApprovesOnlyOnPurpose(t *testing.T) {
	e := newSecEnv(t)
	id, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &models.ProxyHost{Domains: "planted.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true,
		ClientAuthMode: "require_and_verify", ClientAuthCAFiles: tcaProbe})
	if err != nil {
		t.Fatal(err)
	}
	page := e.do(t, "admin", http.MethodGet, fmt.Sprintf("/proxy-hosts/%d/edit", id), nil).Body.String()
	if !strings.Contains(page, "data-client-auth-ca-approve") {
		t.Error("the administrator's edit page does not flag the unapproved list")
	}
	rec := e.do(t, "admin", http.MethodPost, fmt.Sprintf("/proxy-hosts/%d", id), tcaEditForm(t, e, "admin", id, url.Values{"notes": {"x"}}))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("admin save: %d %s", rec.Code, rec.Body.String())
	}
	if _, approved := tcaApproval(t, e, id); approved != "" {
		t.Fatalf("an unrelated admin save approved %q", approved)
	}
	if rec := e.json(t, "admin", http.MethodPut, fmt.Sprintf("/api/v1/proxy-hosts/%d", id), map[string]any{"notes": "y"}); rec.Code != http.StatusOK {
		t.Fatalf("admin REST notes: %d %s", rec.Code, rec.Body.String())
	}
	if _, approved := tcaApproval(t, e, id); approved != "" {
		t.Fatalf("an unrelated admin REST update approved %q", approved)
	}
	// The export of the held host fails closed.
	if body := e.do(t, "admin", http.MethodGet, fmt.Sprintf("/proxy-hosts/%d/export.caddyfile", id), nil).Body.String(); strings.Contains(body, tcaProbe) || !strings.Contains(body, "not approved by an administrator") {
		t.Errorf("the export did not fail closed for the unapproved CA files: %s", body)
	}
	rec = e.do(t, "admin", http.MethodPost, fmt.Sprintf("/proxy-hosts/%d", id), tcaEditForm(t, e, "admin", id, url.Values{"client_auth_ca_approve": {"on"}}))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("admin approve: %d %s", rec.Code, rec.Body.String())
	}
	if _, approved := tcaApproval(t, e, id); approved != tcaProbe {
		t.Fatalf("ticking the box approved %q", approved)
	}
	// Over REST, sending the stored list back (a GET, change, PUT round
	// trip) does not approve it; client_auth_ca_approve does, and GET says
	// whether the list is approved.
	id2, _ := models.CreateProxyHost(e.db, 1, e.ids["alice"], &models.ProxyHost{Domains: "planted2.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true,
		ClientAuthMode: "require_and_verify", ClientAuthCAFiles: tcaProbe})
	path2 := fmt.Sprintf("/api/v1/proxy-hosts/%d", id2)
	if rec := e.json(t, "admin", http.MethodPut, path2, map[string]any{"client_auth_ca_files": tcaProbe, "tags": "x"}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"client_auth_ca_approved":false`) {
		t.Fatalf("admin REST round trip: %d %s", rec.Code, rec.Body.String())
	}
	if _, approved := tcaApproval(t, e, id2); approved != "" {
		t.Errorf("a REST round trip approved %q", approved)
	}
	if rec := e.json(t, "admin", http.MethodPut, path2, map[string]any{"client_auth_ca_approve": true}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"client_auth_ca_approved":true`) {
		t.Fatalf("admin REST approve: %d %s", rec.Code, rec.Body.String())
	}
	if _, approved := tcaApproval(t, e, id2); approved != tcaProbe {
		t.Errorf("client_auth_ca_approve approved %q", approved)
	}
	// A non-admin's client_auth_ca_approve means nothing.
	id3, _ := models.CreateProxyHost(e.db, 1, e.ids["alice"], &models.ProxyHost{Domains: "planted3.alice.test", ForwardScheme: "http", ForwardHost: "203.0.113.9", ForwardPort: 80, Enabled: true,
		ClientAuthMode: "require_and_verify", ClientAuthCAFiles: tcaProbe})
	if rec := e.json(t, "alice", http.MethodPut, fmt.Sprintf("/api/v1/proxy-hosts/%d", id3), map[string]any{"client_auth_ca_approve": true}); rec.Code != http.StatusForbidden {
		t.Errorf("a non-admin's approve -> %d", rec.Code)
	}
	if _, approved := tcaApproval(t, e, id3); approved != "" {
		t.Errorf("a non-admin approved %q", approved)
	}
}

// An administrator's snippet that names trusted_ca_cert_file is withheld
// from non-admin accounts: through {args…} the importer could pick the path.
func TestClientAuthCASnippetWithheld(t *testing.T) {
	set := tenantSnippetSetFrom([]caddy.CaddyfileSnippet{
		{Name: "mtls", Text: "(mtls) {\n\ttls {\n\t\tclient_auth {\n\t\t\ttrusted_ca_cert_file {args[0]}\n\t\t}\n\t}\n}"},
		{Name: "hdr", Text: "(hdr) {\n\theader X-A b\n}"},
	})
	if set["mtls"].Withheld == "" {
		t.Error("a snippet naming trusted_ca_cert_file is shared")
	}
	if set["hdr"].Withheld != "" {
		t.Errorf("an ordinary snippet is withheld: %s", set["hdr"].Withheld)
	}
}

// An administrator turning client certificate authentication off keeps
// the approval too.
func TestClientAuthCAAdminOffKeepsApproval(t *testing.T) {
	e := newSecEnv(t)
	id := tcaAliceHostApproved(t, e, "adminoff.alice.test")
	if rec := e.json(t, "admin", http.MethodPut, fmt.Sprintf("/api/v1/proxy-hosts/%d", id), map[string]any{"client_auth_mode": "off"}); rec.Code != http.StatusOK {
		t.Fatalf("admin off: %d %s", rec.Code, rec.Body.String())
	}
	if files, approved := tcaApproval(t, e, id); files != "" || approved != tcaApproved {
		t.Errorf("after the admin's off: files %q approved %q", files, approved)
	}
}
