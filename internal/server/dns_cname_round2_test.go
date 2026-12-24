// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/X4Applegate/caddyui/internal/auth"
	"github.com/X4Applegate/caddyui/internal/dns"
	"github.com/X4Applegate/caddyui/internal/models"
	"github.com/X4Applegate/caddyui/web"
)

// Issue #179, review round 2. Same in-memory provider as dns_cname_test.go:
// no provider API is ever called.

// doOn performs a request with the selected-server cookie set to serverID.
func (c *cnameEnv) doOn(t *testing.T, who string, serverID int64, method, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	req.RemoteAddr = "172.18.0.9:5555"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tok := c.tokens[who]
	req.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: tok})
	req.AddCookie(&http.Cookie{Name: serverCookie, Value: strconv.FormatInt(serverID, 10)})
	req.Header.Set("X-CSRF-Token", c.s.csrfTokenFor(tok))
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	return rec
}

// activity returns the Activity log entries for an action, as "target|ok|detail".
func (c *cnameEnv) activity(t *testing.T, action string) []string {
	t.Helper()
	rows, err := c.db.Query(`SELECT target, success, detail FROM activity_log WHERE action = ? ORDER BY id`, action)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var target, detail string
		var ok int
		if err := rows.Scan(&target, &ok, &detail); err != nil {
			t.Fatal(err)
		}
		out = append(out, target+"|"+strconv.Itoa(ok)+"|"+detail)
	}
	return out
}

func (c *cnameEnv) settingsDNS(t *testing.T, who string, extra url.Values) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"settings_section": {"dns"}, "server_dns_defaults_1": {"1"}}
	for k, v := range extra {
		form[k] = v
	}
	return c.do(t, who, http.MethodPost, "/settings", form)
}

// Fix 1 (High): free-text record contents never reach the page, and the
// form builds its warning with textContent only.
func TestCNAMECheckRecordNeverSendsFreeTextAndFormsUseText(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	payload := `<img src=x onerror=alert(document.cookie)>`
	c.dns.seed("app.example.com", "TXT", payload)
	c.dns.seed("app.example.com", "MX", "10 <svg onload=alert(1)>")
	c.dns.seed("app.example.com", "A", "198.51.100.1")
	for _, who := range []string{"admin", "alice"} {
		r := c.do(t, who, http.MethodGet, "/api/dns-zones/check-record?provider="+c.dns.id+"&profile="+c.profile+"&zone="+fakeZoneID+"&zone_name="+fakeZoneName+"&fqdn=app.example.com&type=CNAME", nil)
		body := r.Body.String()
		if strings.Contains(body, "onerror") || strings.Contains(body, "onload") || strings.Contains(body, "img src") {
			t.Fatalf("%s: free-text record content was sent: %s", who, body)
		}
		if !strings.Contains(body, `"198.51.100.1"`) || !strings.Contains(body, `"TXT"`) || !strings.Contains(body, `"MX"`) {
			t.Errorf("%s: the check lost the record types or the A address: %s", who, body)
		}
	}
	// The forms render the per-hostname warning with the DOM API only.
	for _, name := range []string{"templates/proxy_host_form.html", "templates/raw_route_form.html"} {
		raw, err := fs.ReadFile(web.FS, name)
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		i := strings.Index(src, "function renderMultiStatus(")
		j := strings.Index(src[i:], "var lastCheck")
		if i < 0 || j < 0 {
			t.Fatalf("%s: renderMultiStatus not found", name)
		}
		fn := src[i : i+j]
		if strings.Contains(fn, "innerHTML") || strings.Contains(fn, "insertAdjacentHTML") {
			t.Errorf("%s: renderMultiStatus builds markup from DNS data", name)
		}
		if name == "templates/proxy_host_form.html" {
			k := strings.Index(src, "function renderDNSCheckRows(")
			if k < 0 || !strings.Contains(src[k:k+1500], "name.textContent = r.fqdn") || strings.Contains(src[k:k+1500], "innerHTML") {
				t.Errorf("%s: renderDNSCheckRows must use textContent only", name)
			}
		} else if !strings.Contains(fn, "name.textContent = r.fqdn") {
			t.Errorf("%s: the host name is not set as text", name)
		}
	}
}

// Fix 2: the DNS defaults, IP and tenant permission come from the host's
// own server, never from the server selected in the UI.
func TestCNAMEUsesTheHostsOwnServerNotTheSelectedOne(t *testing.T) {
	// The fake DNS provider handles writes, but the tenant guard also resolves the host.
	fakeDNS(t, map[string][]string{"alice.example.com": {"203.0.113.10"}})
	c := newCNAMEEnv(t, fakeDNSCNAME)
	srv1, _ := models.GetCaddyServer(c.db, 1)
	sid2, err := models.CreateCaddyServer(c.db, &models.CaddyServer{Name: "second", AdminURL: srv1.AdminURL, Type: models.CaddyServerTypeManaged, PublicIP: "203.0.113.99"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := models.SetCaddyServerDNSDefaults(c.db, sid2, "CNAME", "other.example.net", true); err != nil {
		t.Fatal(err)
	}
	c.setServerIP(t, "203.0.113.10")
	c.setServerDefaults(t, "", "", false) // server 1: A, tenants may not choose

	h, rec := c.create(t, "alice", c.hostForm("alice.example.com", nil))
	if h == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "tenant create", "create A alice.example.com 203.0.113.10")
	// The tenant selects server 2 (whose policy lets tenants choose) and
	// asks for a CNAME on its server-1 host: ignored, nothing written.
	if r := c.doOn(t, "alice", sid2, http.MethodPost, "/proxy-hosts/"+strconv.FormatInt(h.ID, 10), c.hostForm("alice.example.com", url.Values{"dns_record_type": {"CNAME"}})); r.Code != http.StatusSeeOther {
		t.Fatalf("tenant save: %d %s", r.Code, refusal(r))
	}
	wantWrites(t, c.dns, "tenant save with server 2 selected")
	if got := c.host(t, h.ID); got.DNSRecordType != "" || managedDNSRecordSpec(got).Type != "A" {
		t.Fatalf("server 2's tenant policy applied to a server-1 host: type %q managed %q", got.DNSRecordType, got.DNSManagedType)
	}

	// An administrator's unchanged save from a tab on server 2 must not
	// re-point a server-1 CNAME host to server 2's target.
	c.setServerDefaults(t, "CNAME", "home.example.com", false)
	h2, rec := c.create(t, "admin", c.hostForm("app.example.com", nil))
	if h2 == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "admin create", "create CNAME app.example.com home.example.com")
	if r := c.doOn(t, "admin", sid2, http.MethodPost, "/proxy-hosts/"+strconv.FormatInt(h2.ID, 10), c.hostForm("app.example.com", nil)); r.Code != http.StatusSeeOther {
		t.Fatalf("admin save: %d %s", r.Code, refusal(r))
	}
	wantWrites(t, c.dns, "admin unchanged save with server 2 selected")
	wantManaged(t, c.host(t, h2.ID), "CNAME", "home.example.com", 1)
	// And the edit form shows the host's own server's default.
	page := c.doOn(t, "admin", sid2, http.MethodGet, "/proxy-hosts/"+strconv.FormatInt(h2.ID, 10)+"/edit", url.Values{}).Body.String()
	if !strings.Contains(page, `data-default-type="CNAME"`) || strings.Contains(page, `placeholder="other.example.net"`) {
		t.Error("the edit form shows the selected server's DNS defaults instead of the host's")
	}
}

// Fix 3a: a record that can't be removed stays on the row, nothing is
// written next to it, the problem is shown and logged, and the next save
// retries.
func TestCNAMEDeleteFailureKeepsRecordsAndRetries(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	c.setServerDefaults(t, "CNAME", "home.example.com", false)
	h, rec := c.create(t, "admin", c.hostForm("app.example.com", url.Values{"dns_record_type": {"A"}}))
	if h == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	h = c.host(t, h.ID)
	c.dns.take()
	c.dns.deleteErr = errors.New("provider down (token=SHOULD-NOT-LEAK)")
	r := c.update(t, "admin", h.ID, c.hostForm("app.example.com", url.Values{"dns_record_type": {""}}))
	if r.Code != http.StatusSeeOther || !strings.HasSuffix(r.Header().Get("Location"), "/deploying") {
		t.Fatalf("save with a failing delete: %d %q", r.Code, r.Header().Get("Location"))
	}
	wantWrites(t, c.dns, "failed delete", "delete "+h.DNSRecordID)
	got := c.host(t, h.ID)
	if got.DNSRecordID != h.DNSRecordID || managedDNSRecordSpec(got).Type != "A" {
		t.Fatalf("the undeletable record was forgotten: %q %q", got.DNSRecordID, got.DNSManagedType)
	}
	if !strings.Contains(got.DNSRecordProblem, "could not remove") || strings.Contains(got.DNSRecordProblem, "SHOULD-NOT-LEAK") {
		t.Fatalf("problem = %q", got.DNSRecordProblem)
	}
	if a := c.activity(t, "dns_record"); len(a) != 1 || !strings.Contains(a[0], "|0|app.example.com: CaddyUI could not remove") {
		t.Fatalf("activity = %q", a)
	}
	status := c.do(t, "admin", http.MethodGet, "/api/proxy-hosts/"+strconv.FormatInt(h.ID, 10)+"/deploy-status", nil).Body.String()
	if !strings.Contains(status, `"dns_problem":"CaddyUI could not remove`) {
		t.Errorf("deploy-status does not carry the problem: %s", status)
	}
	if dep := c.do(t, "admin", http.MethodGet, "/proxy-hosts/"+strconv.FormatInt(h.ID, 10)+"/deploying", nil).Body.String(); !strings.Contains(dep, `id="dns-problem"`) || !strings.Contains(dep, "could not remove") {
		t.Error("the deploying page does not show the problem")
	}
	if edit := c.do(t, "admin", http.MethodGet, "/proxy-hosts/"+strconv.FormatInt(h.ID, 10)+"/edit", nil).Body.String(); !strings.Contains(edit, `id="dns-record-problem"`) {
		t.Error("the edit form does not show the problem")
	}

	// The provider is back: an unchanged save retries the delete and writes the CNAME.
	c.dns.deleteErr = nil
	if r := c.update(t, "admin", h.ID, c.hostForm("app.example.com", nil)); r.Code != http.StatusSeeOther {
		t.Fatalf("retry save: %s", refusal(r))
	}
	wantWrites(t, c.dns, "retry", "delete "+h.DNSRecordID, "create CNAME app.example.com home.example.com")
	got = c.host(t, h.ID)
	wantManaged(t, got, "CNAME", "home.example.com", 1)
	if got.DNSRecordProblem != "" {
		t.Fatalf("problem not cleared: %q", got.DNSRecordProblem)
	}

	// Deleting a host whose record can't be removed says so in the Activity log.
	c.dns.deleteErr = errors.New("down")
	c.do(t, "admin", http.MethodPost, "/proxy-hosts/"+strconv.FormatInt(h.ID, 10)+"/delete", url.Values{})
	if a := c.activity(t, "dns_record"); len(a) != 2 || !strings.Contains(a[1], "still at the provider") {
		t.Fatalf("activity after delete = %q", a)
	}
}

// Fix 3b: names left without a record are retried on the next save.
func TestCNAMEPartialFailureIsRetriedOnNextSave(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerDefaults(t, "CNAME", "home.example.com", false)
	c.dns.createErrFor = map[string]bool{"www.example.com": true}
	h, rec := c.create(t, "admin", c.hostForm("app.example.com, www.example.com", nil))
	if h == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "partial create", "create CNAME app.example.com home.example.com", "create CNAME www.example.com home.example.com")
	h = c.host(t, h.ID)
	wantManaged(t, h, "CNAME", "home.example.com", 1)
	if !strings.Contains(h.DNSRecordProblem, "No CNAME record for www.example.com") || strings.Contains(h.DNSRecordProblem, "SHOULD-NOT-LEAK") {
		t.Fatalf("problem = %q", h.DNSRecordProblem)
	}
	c.dns.createErrFor = nil
	if r := c.update(t, "admin", h.ID, c.hostForm("app.example.com, www.example.com", nil)); r.Code != http.StatusSeeOther {
		t.Fatalf("retry save: %s", refusal(r))
	}
	wantWrites(t, c.dns, "retry", "delete "+h.DNSRecordID, "create CNAME app.example.com home.example.com", "create CNAME www.example.com home.example.com")
	got := c.host(t, h.ID)
	wantManaged(t, got, "CNAME", "home.example.com", 2)
	if got.DNSRecordProblem != "" {
		t.Fatalf("problem not cleared: %q", got.DNSRecordProblem)
	}

	// The same retry from Settings → DNS "Retry re-point", with nothing
	// about the host's type changing.
	c.dns.createErrFor = map[string]bool{"api2.example.com": true}
	h2, rec := c.create(t, "admin", c.hostForm("api.example.com, api2.example.com", nil))
	if h2 == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	h2 = c.host(t, h2.ID)
	if h2.DNSRecordProblem == "" {
		t.Fatal("no problem recorded for the missing name")
	}
	c.dns.createErrFor = nil
	c.dns.take()
	if r := c.do(t, "admin", http.MethodPost, "/settings/dns/repoint", url.Values{"repoint_server_id": {"1"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("retry: %d", r.Code)
	}
	wantWrites(t, c.dns, "retry from Settings", "delete "+h2.DNSRecordID, "create CNAME api.example.com home.example.com", "create CNAME api2.example.com home.example.com")
	if got := c.host(t, h2.ID); got.DNSRecordProblem != "" || len(splitDNSRecordIDs(got.DNSRecordID)) != 2 {
		t.Fatalf("after Retry: records %q problem %q", got.DNSRecordID, got.DNSRecordProblem)
	}
}

// Fix 3c and design question 3: a change a host only inherits never locks
// its form; the re-point is visible (Activity log, Settings → DNS) and can
// be retried.
func TestCNAMEInheritedChangeNeverLocksTheFormAndIsRetriable(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	h, rec := c.create(t, "alice", c.hostForm("alice.example.com", nil))
	if h == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	h = c.host(t, h.ID)
	c.dns.seed("alice.example.com", "TXT", "site-verification")
	c.dns.take()

	if r := c.settingsDNS(t, "admin", url.Values{"server_ip_1": {"203.0.113.10"}, "server_dns_record_type_1": {"CNAME"}, "server_dns_cname_target_1": {"home.example.com"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("settings: %d", r.Code)
	}
	wantWrites(t, c.dns, "blocked re-point")
	got := c.host(t, h.ID)
	if got.DNSRecordID != h.DNSRecordID || !strings.Contains(got.DNSRecordProblem, "Not re-pointed") {
		t.Fatalf("re-point outcome: records %q problem %q", got.DNSRecordID, got.DNSRecordProblem)
	}
	if a := c.activity(t, "dns_record"); len(a) != 1 || !strings.Contains(a[0], "proxy:"+strconv.FormatInt(h.ID, 10)+"|0|") || !strings.Contains(a[0], "TXT") {
		t.Fatalf("activity = %q", a)
	}
	page := c.do(t, "admin", http.MethodGet, "/settings/dns", nil).Body.String()
	if !strings.Contains(page, `id="server-dns-problems-1"`) || !strings.Contains(page, "alice.example.com") || !strings.Contains(page, `formaction="/settings/dns/repoint"`) {
		t.Fatal("Settings → DNS does not list the host that was not re-pointed, with a Retry button")
	}

	// The tenant can still save the host (another field changes): the
	// records stay and the reason is kept, instead of a refusal.
	form := c.hostForm("alice.example.com", url.Values{"forward_port": {"9090"}})
	if r := c.update(t, "alice", h.ID, form); r.Code != http.StatusSeeOther {
		t.Fatalf("the tenant's save was refused: %s", refusal(r))
	}
	wantWrites(t, c.dns, "tenant save")
	got = c.host(t, h.ID)
	if got.ForwardPort != 9090 || got.DNSRecordID != h.DNSRecordID || !strings.Contains(got.DNSRecordProblem, "Kept the current DNS records") {
		t.Fatalf("after the tenant's save: port %d records %q problem %q", got.ForwardPort, got.DNSRecordID, got.DNSRecordProblem)
	}

	// Only an administrator may retry.
	if r := c.do(t, "alice", http.MethodPost, "/settings/dns/repoint", url.Values{"repoint_server_id": {"1"}}); r.Code != http.StatusForbidden {
		t.Fatalf("tenant retry → %d, want 403", r.Code)
	}
	// The blocker is gone; Retry re-points.
	c.dns.recs = c.dns.records()[:0]
	c.dns.recs = append(c.dns.recs, dns.Record{ID: h.DNSRecordID, Name: "alice.example.com", Type: "A", Content: "203.0.113.10"})
	if r := c.do(t, "admin", http.MethodPost, "/settings/dns/repoint", url.Values{"repoint_server_id": {"1"}}); r.Code != http.StatusSeeOther || !strings.Contains(r.Header().Get("Location"), "repoint=1") {
		t.Fatalf("retry → %d %q", r.Code, r.Header().Get("Location"))
	}
	wantWrites(t, c.dns, "retry", "delete "+h.DNSRecordID, "create CNAME alice.example.com home.example.com")
	got = c.host(t, h.ID)
	wantManaged(t, got, "CNAME", "home.example.com", 1)
	if got.DNSRecordProblem != "" {
		t.Fatalf("problem not cleared: %q", got.DNSRecordProblem)
	}
	if a := c.activity(t, "dns_repoint"); len(a) != 1 || !strings.Contains(a[0], "|1|alice.example.com: re-pointed to CNAME → home.example.com") {
		t.Fatalf("dns_repoint activity = %q", a)
	}
	if page := c.do(t, "admin", http.MethodGet, "/settings/dns?repoint=1", nil).Body.String(); strings.Contains(page, `id="server-dns-problems-1"`) || !strings.Contains(page, `id="dns-repoint-started"`) {
		t.Error("Settings → DNS still lists the host after a successful retry, or hides the started notice")
	}
}

// Design question 2: an inherited CNAME default on an apex name falls back
// to A (with a note) where the provider can't hold an apex CNAME; an
// explicit per-host CNAME there is refused; on Cloudflare-style flattening
// an apex that has MX/TXT records is refused with that explained.
func TestCNAMEApexInheritedFallsBackToA(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	c.setServerDefaults(t, "CNAME", "home.example.net", false)
	h, rec := c.create(t, "admin", c.hostForm("example.com", nil))
	if h == nil {
		t.Fatalf("inherited apex host refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "apex fallback", "create A example.com 203.0.113.10")
	if edit := c.do(t, "admin", http.MethodGet, "/proxy-hosts/"+strconv.FormatInt(h.ID, 10)+"/edit", nil).Body.String(); !strings.Contains(edit, `id="dns-record-note"`) || !strings.Contains(edit, "gets an A record") {
		t.Error("the form does not explain the apex fallback")
	}
	// A save keeps the A record (the fallback is stable, not a pending change).
	if r := c.update(t, "admin", h.ID, c.hostForm("example.com", nil)); r.Code != http.StatusSeeOther {
		t.Fatalf("save: %s", refusal(r))
	}
	wantWrites(t, c.dns, "apex unchanged save")
	// An explicit per-host CNAME at the apex is refused.
	if r := c.update(t, "admin", h.ID, c.hostForm("example.com", url.Values{"dns_record_type": {"CNAME"}})); !strings.Contains(refusal(r), "is the apex of the zone") {
		t.Fatalf("explicit apex CNAME: %q", refusal(r))
	}

	cf := newCNAMEEnv(t, fakeDNSApex)
	cf.setServerDefaults(t, "CNAME", "home.example.net", false)
	cf.dns.seed("example.com", "MX", "10 mail.example.com")
	_, rec = cf.create(t, "admin", cf.hostForm("example.com", nil))
	if msg := refusal(rec); !strings.Contains(msg, "an MX record that CaddyUI doesn't recognise") || !strings.Contains(msg, "mail (MX) and verification (TXT)") {
		t.Fatalf("apex CNAME next to MX on a flattening provider: %q", msg)
	}
	wantWrites(t, cf.dns, "flattening apex with MX")
}

// Fix 4: a redirection clone doesn't share record IDs, and an Advanced-route
// edit the preview refuses leaves the records alone.
func TestCNAMERedirectCloneAndRefusedRawEditKeepRecords(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	dnsForm := url.Values{"dns_provider": {c.dns.id}, "dns_profile_id": {c.profile}, "dns_zone_id": {fakeZoneID}, "dns_zone_name": {fakeZoneName}, "dns_create_record": {"on"}}
	rf := url.Values{"domains": {"old.example.com"}, "forward_scheme": {"https"}, "forward_domain": {"new.example.org"}, "forward_http_code": {"301"}, "enabled": {"on"}}
	for k, v := range dnsForm {
		rf[k] = v
	}
	if r := c.do(t, "admin", http.MethodPost, "/redirection-hosts", rf); r.Code != http.StatusSeeOther {
		t.Fatalf("redirect create: %d %s", r.Code, refusal(r))
	}
	wantWrites(t, c.dns, "redirect create", "create A old.example.com 203.0.113.10")
	var rid int64
	var recID string
	if err := c.db.QueryRow(`SELECT id, dns_record_id FROM redirection_hosts WHERE domains = 'old.example.com'`).Scan(&rid, &recID); err != nil || recID == "" {
		t.Fatalf("redirect row: %v %q", err, recID)
	}
	if r := c.do(t, "admin", http.MethodPost, "/redirection-hosts/"+strconv.FormatInt(rid, 10)+"/clone", url.Values{}); r.Code != http.StatusSeeOther {
		t.Fatalf("clone: %d", r.Code)
	}
	var cloneID int64
	var cloneRec string
	if err := c.db.QueryRow(`SELECT id, dns_record_id FROM redirection_hosts WHERE id != ?`, rid).Scan(&cloneID, &cloneRec); err != nil {
		t.Fatal(err)
	}
	if cloneRec != "" {
		t.Fatalf("the redirection clone claims the source's record %q", cloneRec)
	}
	c.do(t, "admin", http.MethodPost, "/redirection-hosts/"+strconv.FormatInt(cloneID, 10)+"/delete", url.Values{})
	wantWrites(t, c.dns, "delete the clone")

	// Advanced route with a managed A record; an edit the preview refuses.
	route := func(host string) url.Values {
		v := url.Values{"label": {"r"}, "enabled": {"on"},
			"json_data": {`{"match":[{"host":["` + host + `"]}],"handle":[{"handler":"static_response","body":"x"}]}`}}
		for k, vals := range dnsForm {
			v[k] = vals
		}
		return v
	}
	if r := c.do(t, "admin", http.MethodPost, "/raw-routes", route("raw.example.com")); r.Code != http.StatusSeeOther {
		t.Fatalf("raw create: %d %s", r.Code, refusal(r))
	}
	wantWrites(t, c.dns, "raw create", "create A raw.example.com 203.0.113.10")
	var rawID int64
	var rawRec string
	if err := c.db.QueryRow(`SELECT id, dns_record_id FROM raw_routes`).Scan(&rawID, &rawRec); err != nil || rawRec == "" {
		t.Fatalf("raw row: %v %q", err, rawRec)
	}
	c.mu.Lock()
	c.loadError = "loading config: refused by test"
	c.mu.Unlock()
	r := c.do(t, "admin", http.MethodPost, "/raw-routes/"+strconv.FormatInt(rawID, 10), route("raw2.example.com"))
	c.mu.Lock()
	c.loadError = ""
	c.mu.Unlock()
	if r.Code == http.StatusSeeOther {
		t.Fatal("the preview did not refuse the edit")
	}
	wantWrites(t, c.dns, "refused raw edit")
	var after string
	_ = c.db.QueryRow(`SELECT dns_record_id FROM raw_routes WHERE id = ?`, rawID).Scan(&after)
	stillThere := false
	for _, r := range c.dns.records() {
		stillThere = stillThere || r.ID == rawRec
	}
	if after != rawRec || !stillThere {
		t.Fatalf("a refused edit removed the route's record: row %q, zone %+v", after, c.dns.records())
	}
	// An accepted edit replaces it as before.
	if r := c.do(t, "admin", http.MethodPost, "/raw-routes/"+strconv.FormatInt(rawID, 10), route("raw2.example.com")); r.Code != http.StatusSeeOther {
		t.Fatalf("raw edit: %d %s", r.Code, refusal(r))
	}
	wantWrites(t, c.dns, "raw edit", "delete "+rawRec, "create A raw2.example.com 203.0.113.10")
}

// Low 5: the DDNS-name guard covers redirections, Advanced routes and
// per-host administrator targets.
func TestCNAMETenantDDNSNameGuardEverywhere(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	c.setServerDefaults(t, "CNAME", "home.example.com", false)
	dnsForm := url.Values{"dns_provider": {c.dns.id}, "dns_profile_id": {c.profile}, "dns_zone_id": {fakeZoneID}, "dns_zone_name": {fakeZoneName}, "dns_create_record": {"on"}}
	const want = "is a CNAME target other hosts point at"

	rf := url.Values{"domains": {"home.example.com"}, "forward_scheme": {"https"}, "forward_domain": {"evil.example.org"}, "forward_http_code": {"301"}, "enabled": {"on"}}
	for k, v := range dnsForm {
		rf[k] = v
	}
	if r := c.do(t, "alice", http.MethodPost, "/redirection-hosts", rf); !strings.Contains(refusal(r), want) && !strings.Contains(r.Body.String(), want) {
		t.Errorf("tenant redirect at the DDNS name: %d %q", r.Code, refusal(r))
	}
	raw := url.Values{"label": {"r"}, "enabled": {"on"}, "json_data": {`{"match":[{"host":["home.example.com"]}],"handle":[{"handler":"static_response","body":"x"}]}`}}
	for k, v := range dnsForm {
		raw[k] = v
	}
	if r := c.do(t, "alice", http.MethodPost, "/raw-routes", raw); !strings.Contains(r.Body.String(), want) {
		t.Errorf("tenant Advanced route at the DDNS name: %d", r.Code)
	}
	// A per-host target an administrator set is protected too.
	if h, rec := c.create(t, "admin", c.hostForm("app.example.com", url.Values{"dns_cname_target": {"app-ddns.example.com"}})); h == nil {
		t.Fatalf("admin create: %s", refusal(rec))
	}
	if _, rec := c.create(t, "alice", c.hostForm("app-ddns.example.com", nil)); !strings.Contains(refusal(rec), want) {
		t.Errorf("tenant proxy host at an admin per-host target: %q", refusal(rec))
	}
	wantWrites(t, c.dns, "guards", "create CNAME app.example.com app-ddns.example.com")
}

// Low 6: GoDaddy/Gandi-style IDs name a whole record set, so an ID match is
// not ownership: content must match, and a set holding someone else's value
// is never deleted.
func TestCNAMENameScopedIDsNeedAContentMatch(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSScoped)
	c.setServerIP(t, "203.0.113.10")
	h, rec := c.create(t, "admin", c.hostForm("app.example.com", nil))
	if h == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	h = c.host(t, h.ID)
	if h.DNSRecordID != "A|app" {
		t.Fatalf("record ID = %q", h.DNSRecordID)
	}
	c.dns.seed("app.example.com", "A", "198.51.100.7") // same set, someone else's value
	c.dns.take()
	// Switching to CNAME: the foreign value carries CaddyUI's ID but is not CaddyUI's.
	r := c.update(t, "admin", h.ID, c.hostForm("app.example.com", url.Values{"dns_record_type": {"CNAME"}, "dns_cname_target": {"home.example.com"}}))
	if msg := refusal(r); !strings.Contains(msg, "an A record that CaddyUI doesn't recognise") {
		t.Fatalf("CNAME next to a foreign value in a shared set: %q", msg)
	}
	wantWrites(t, c.dns, "refused switch")
	// Deleting the host must not delete the set (it holds the foreign value).
	c.do(t, "admin", http.MethodPost, "/proxy-hosts/"+strconv.FormatInt(h.ID, 10)+"/delete", url.Values{})
	wantWrites(t, c.dns, "delete with a shared set")
	if len(c.dns.records()) != 2 {
		t.Fatalf("the shared set was deleted: %+v", c.dns.records())
	}
	if a := c.activity(t, "dns_record"); len(a) != 1 || !strings.Contains(a[0], "doesn't recognise") {
		t.Fatalf("activity = %q", a)
	}
	// A set that no longer holds CaddyUI's value is forgotten, not deleted.
	h2, rec := c.create(t, "admin", c.hostForm("www.example.com", nil))
	if h2 == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	h2 = c.host(t, h2.ID)
	c.dns.mu.Lock()
	for i := range c.dns.recs {
		if c.dns.recs[i].Name == "www.example.com" {
			c.dns.recs[i].Content = "198.51.100.8" // someone replaced the value
		}
	}
	c.dns.mu.Unlock()
	c.dns.take()
	c.do(t, "admin", http.MethodPost, "/proxy-hosts/"+strconv.FormatInt(h2.ID, 10)+"/delete", url.Values{})
	wantWrites(t, c.dns, "delete a set that is no longer ours")
}

// Low 7/8: provider calls are serialized per provider+zone, and a re-point in
// a zone that is no longer allowed keeps the record IDs.
func TestCNAMESerializedCallsAndAllowListKeepsIDs(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.dns.slow = true
	client := c.s.dnsClientFor(c.dns.id, c.profile)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = client.CreateRecord(dns.Zone{ID: fakeZoneID, Name: fakeZoneName}, "n"+strconv.Itoa(i)+".example.com", "203.0.113.1", "A", 0)
			_, _ = client.FindRecord(dns.Zone{ID: fakeZoneID, Name: fakeZoneName}, "n0.example.com")
		}(i)
	}
	wg.Wait()
	if c.dns.overlap {
		t.Fatal("two provider calls ran at once in one zone")
	}
	c.dns.slow = false
	c.dns.recs = nil
	c.dns.take()

	c.setServerIP(t, "203.0.113.10")
	h, rec := c.create(t, "admin", c.hostForm("app.example.com", nil))
	if h == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	h = c.host(t, h.ID)
	c.dns.take()
	body, _ := json.Marshal([]dnsCredentialProfile{{ID: c.profile, Name: "Fake", ProviderID: c.dns.id,
		Credentials: map[string]string{"fake_token": t.Name() + "/" + c.dns.id}, ZoneAllowlist: []string{"other.org"}}})
	if err := models.SetSetting(c.db, settingDNSProfilesJSON, string(body)); err != nil {
		t.Fatal(err)
	}
	if r := c.settingsDNS(t, "admin", url.Values{"server_ip_1": {"203.0.113.10"}, "server_dns_record_type_1": {"CNAME"}, "server_dns_cname_target_1": {"home.example.com"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("settings: %d", r.Code)
	}
	wantWrites(t, c.dns, "re-point in an excluded zone")
	got := c.host(t, h.ID)
	if got.DNSRecordID != h.DNSRecordID || !strings.Contains(got.DNSRecordProblem, "allow-list") {
		t.Fatalf("excluded zone: records %q (were %q), problem %q", got.DNSRecordID, h.DNSRecordID, got.DNSRecordProblem)
	}
}

// Low 9: the deploying page's JS strings are quoted once, and the record-type
// picker re-runs the pre-flight check.
func TestCNAMEDeployingPageQuotingAndTypeListener(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerDefaults(t, "CNAME", "home.example.com", false)
	h, rec := c.create(t, "admin", c.hostForm("app.example.com", nil))
	if h == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	dep := c.do(t, "admin", http.MethodGet, "/proxy-hosts/"+strconv.FormatInt(h.ID, 10)+"/deploying", nil).Body.String()
	if !strings.Contains(dep, `var firstDomain = "app.example.com"`) {
		t.Error("firstDomain is not a plain JS string")
	}
	form := c.do(t, "admin", http.MethodGet, "/proxy-hosts/new?mode=advanced", nil).Body.String()
	if !strings.Contains(form, "recordTypeSel.addEventListener('change', scheduleCheck)") {
		t.Error("changing the record type does not re-run the check")
	}
	raw, _ := fs.ReadFile(web.FS, "templates/raw_route_deploying.html")
	if strings.Contains(string(raw), `printf "%q"`) {
		t.Error("raw_route_deploying.html still double-quotes a JS string")
	}
}
