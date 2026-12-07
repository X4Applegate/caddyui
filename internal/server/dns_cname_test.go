// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/dns"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #179: managed CNAME records pointing at a DDNS host name. Every test
// drives the real router against an in-memory DNS provider registered only
// in this test binary — no provider API is ever called.

const (
	fakeDNSCNAME    = "fakecname"   // writes CNAMEs below the apex only (most providers)
	fakeDNSApex     = "fakeapex"    // also flattens an apex CNAME (Cloudflare's behaviour)
	fakeDNSNoCNAME  = "fakenocname" // a provider that cannot write CNAMEs
	fakeDNSScoped   = "fakescoped"  // GoDaddy-style: IDs "TYPE|name" name a whole record set
	fakeZoneID      = "zone-example"
	fakeOtherZoneID = "zone-other" // a second zone on the account (review round 3)
	fakeZoneName    = "example.com"
)

// fakeDNSProvider keeps one zone in memory and follows real DNS rules: a
// CNAME cannot share its name with any other record.
type fakeDNSProvider struct {
	id     string
	mu     sync.Mutex
	recs   []dns.Record
	calls  []string
	nextID int
	// findErr makes FindRecord fail; lookupIDPrefix makes it report IDs that
	// differ from the ones create returned (as Route 53 / Namecheap can).
	findErr        error
	lookupIDPrefix string
	// Review round 2: deleteErr fails every delete; createErrFor fails the
	// create for those names; inflight/overlap detect two calls at once in
	// one zone.
	deleteErr    error
	createErrFor map[string]bool
	inflight     int
	overlap      bool
	slow         bool
	// Review round 3: onCreate runs once at the next CreateRecord (a save
	// landing while a background job works); findZones records the zone of
	// every lookup.
	onCreate  func()
	findZones []string
}

var fakeDNSByToken sync.Map // fake_token credential -> *fakeDNSProvider

func init() {
	for _, d := range []struct {
		id          string
		cname, apex bool
	}{{fakeDNSCNAME, true, false}, {fakeDNSApex, true, true}, {fakeDNSNoCNAME, false, false}, {fakeDNSScoped, true, false}} {
		desc := dns.Descriptor{
			ID: d.id, DisplayName: "Fake " + d.id, CNAME: d.cname, ApexCNAME: d.apex,
			Credentials: []dns.CredentialField{{Key: "fake_token", Secret: true}},
			Factory: func(creds map[string]string) dns.Provider {
				if v, ok := fakeDNSByToken.Load(creds["fake_token"]); ok {
					return v.(*fakeDNSProvider)
				}
				return nil
			},
		}
		if d.id == fakeDNSScoped {
			desc.NameScopedIDs = true
			desc.RecordSet = func(recordID, zoneName string) (string, string, bool) {
				parts := strings.SplitN(recordID, "|", 2)
				if len(parts) != 2 {
					return "", "", false
				}
				if parts[1] == "@" {
					return dns.NormalizeHostname(zoneName), parts[0], true
				}
				return parts[1] + "." + dns.NormalizeHostname(zoneName), parts[0], true
			}
		}
		dns.Register(desc)
	}
}

// enter/leave flag two provider calls running at once (review round 2:
// calls are serialized per provider+zone).
func (f *fakeDNSProvider) enter() {
	f.mu.Lock()
	f.inflight++
	if f.inflight > 1 {
		f.overlap = true
	}
	slow := f.slow
	f.mu.Unlock()
	if slow {
		time.Sleep(2 * time.Millisecond)
	}
}

func (f *fakeDNSProvider) leave() {
	f.mu.Lock()
	f.inflight--
	f.mu.Unlock()
}

func (f *fakeDNSProvider) ID() string            { return f.id }
func (f *fakeDNSProvider) DisplayName() string   { return "Fake " + f.id }
func (f *fakeDNSProvider) Ping() (string, error) { return "ok", nil }
func (f *fakeDNSProvider) ListZones() ([]dns.Zone, error) {
	return []dns.Zone{{ID: fakeZoneID, Name: fakeZoneName}, {ID: fakeOtherZoneID, Name: "other.org"}}, nil
}

func (f *fakeDNSProvider) CreateRecord(zone dns.Zone, fqdn, content, rtype string, ttl int) (*dns.Record, error) {
	f.enter()
	defer f.leave()
	f.mu.Lock()
	hook := f.onCreate
	f.onCreate = nil
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	fqdn = dns.NormalizeHostname(fqdn)
	f.calls = append(f.calls, fmt.Sprintf("create %s %s %s", rtype, fqdn, content))
	if f.createErrFor[fqdn] {
		return nil, errors.New("fake provider: refused (token=SHOULD-NOT-LEAK)")
	}
	for _, r := range f.recs {
		if r.Name == fqdn && (rtype == "CNAME" || r.Type == "CNAME") {
			return nil, errors.New("fake provider: a CNAME cannot share its name with another record")
		}
	}
	f.nextID++
	id := "r" + strconv.Itoa(f.nextID)
	if f.id == fakeDNSScoped { // GoDaddy-style: the ID names the type+name set, values append
		id = rtype + "|" + dns.SubdomainOf(fqdn, zone.Name)
	}
	rec := dns.Record{ID: id, Name: fqdn, Type: rtype, Content: content}
	f.recs = append(f.recs, rec)
	return &rec, nil
}

func (f *fakeDNSProvider) DeleteRecord(zone dns.Zone, recordID string) error {
	f.enter()
	defer f.leave()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "delete "+recordID)
	if f.deleteErr != nil {
		return f.deleteErr
	}
	kept := f.recs[:0]
	removed := false
	for _, r := range f.recs {
		if r.ID == recordID && (f.id == fakeDNSScoped || !removed) {
			removed = true
			continue // a scoped ID removes the whole set
		}
		kept = append(kept, r)
	}
	f.recs = kept
	return nil
}

func (f *fakeDNSProvider) FindRecord(zone dns.Zone, fqdn string) ([]dns.Record, error) {
	f.enter()
	defer f.leave()
	f.mu.Lock()
	defer f.mu.Unlock()
	fqdn = dns.NormalizeHostname(fqdn)
	f.calls = append(f.calls, "find "+fqdn)
	f.findZones = append(f.findZones, zone.ID)
	if f.findErr != nil {
		return nil, f.findErr
	}
	out := []dns.Record{}
	for _, r := range f.recs {
		if r.Name == fqdn {
			r.ID = f.lookupIDPrefix + r.ID
			out = append(out, r)
		}
	}
	return out, nil
}

// seed adds a record CaddyUI did not create.
func (f *fakeDNSProvider) seed(name, rtype, content string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	id := "foreign" + strconv.Itoa(f.nextID)
	if f.id == fakeDNSScoped {
		id = rtype + "|" + dns.SubdomainOf(name, fakeZoneName)
	}
	f.recs = append(f.recs, dns.Record{ID: id, Name: name, Type: rtype, Content: content})
	return id
}

// take returns the calls since the last take, and resets them.
func (f *fakeDNSProvider) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.calls
	f.calls = nil
	return c
}

func (f *fakeDNSProvider) records() []dns.Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]dns.Record(nil), f.recs...)
}

// writes keeps only create/delete calls: lookups are allowed anywhere.
func writes(calls []string) []string {
	var out []string
	for _, c := range calls {
		if !strings.HasPrefix(c, "find ") {
			out = append(out, c)
		}
	}
	return out
}

func sameCalls(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// cnameEnv is a security-test environment with one fake DNS provider wired
// up as a credential profile, and DNS jobs run synchronously.
type cnameEnv struct {
	*secEnv
	dns     *fakeDNSProvider
	profile string
}

func newCNAMEEnv(t *testing.T, providerID string) *cnameEnv {
	t.Helper()
	e := newSecEnv(t)
	fake := &fakeDNSProvider{id: providerID}
	token := t.Name() + "/" + providerID
	fakeDNSByToken.Store(token, fake)
	t.Cleanup(func() { fakeDNSByToken.Delete(token) })
	profile := "dnsprof_" + providerID
	body, _ := json.Marshal([]dnsCredentialProfile{{ID: profile, Name: "Fake", ProviderID: providerID, Credentials: map[string]string{"fake_token": token}}})
	if err := models.SetSetting(e.db, settingDNSProfilesJSON, string(body)); err != nil {
		t.Fatal(err)
	}
	orig := runDNSBackground
	runDNSBackground = func(f func()) { f() }
	t.Cleanup(func() { runDNSBackground = orig })
	return &cnameEnv{secEnv: e, dns: fake, profile: profile}
}

func (c *cnameEnv) setServerDefaults(t *testing.T, rtype, target string, tenantChoice bool) {
	t.Helper()
	if _, _, err := models.SetCaddyServerDNSDefaults(c.db, 1, rtype, target, tenantChoice); err != nil {
		t.Fatal(err)
	}
}

func (c *cnameEnv) setServerIP(t *testing.T, ip string) {
	t.Helper()
	if _, err := models.SetCaddyServerPublicIP(c.db, 1, ip); err != nil {
		t.Fatal(err)
	}
}

// hostForm is a proxy-host form with managed DNS on in the fake zone.
func (c *cnameEnv) hostForm(domains string, extra url.Values) url.Values {
	v := url.Values{
		"domains": {domains}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.50"}, "forward_port": {"8080"},
		"enabled": {"on"}, "dns_provider": {c.dns.id}, "dns_profile_id": {c.profile},
		"dns_zone_id": {fakeZoneID}, "dns_zone_name": {fakeZoneName}, "dns_create_record": {"on"},
	}
	for k, vals := range extra {
		v[k] = vals
	}
	return v
}

// create posts the form as who and returns the new host (nil when refused)
// with the response.
func (c *cnameEnv) create(t *testing.T, who string, form url.Values) (*models.ProxyHost, *httptest.ResponseRecorder) {
	t.Helper()
	rec := c.do(t, who, http.MethodPost, "/proxy-hosts", form)
	if rec.Code != http.StatusSeeOther {
		return nil, rec
	}
	var id int64
	if err := c.db.QueryRow(`SELECT id FROM proxy_hosts WHERE domains=?`, form.Get("domains")).Scan(&id); err != nil {
		t.Fatalf("created host not found: %v (%s)", err, rec.Header().Get("Location"))
	}
	h, err := models.GetProxyHost(c.db, id)
	if err != nil {
		t.Fatal(err)
	}
	return h, rec
}

func (c *cnameEnv) update(t *testing.T, who string, id int64, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	return c.do(t, who, http.MethodPost, "/proxy-hosts/"+strconv.FormatInt(id, 10), form)
}

func (c *cnameEnv) host(t *testing.T, id int64) *models.ProxyHost {
	t.Helper()
	h, err := models.GetProxyHost(c.db, id)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func wantManaged(t *testing.T, h *models.ProxyHost, rtype, target string, ids int) {
	t.Helper()
	if got := managedDNSRecordSpec(h); got.Type != rtype || got.Content != target || len(splitDNSRecordIDs(h.DNSRecordID)) != ids {
		t.Fatalf("host %d manages %s %q with record IDs %q; want %s %q with %d record(s)", h.ID, got.Type, got.Content, h.DNSRecordID, rtype, target, ids)
	}
}

func wantWrites(t *testing.T, f *fakeDNSProvider, step string, want ...string) {
	t.Helper()
	if got := writes(f.take()); !sameCalls(got, want) {
		t.Fatalf("%s: provider writes = %q, want %q", step, got, want)
	}
}

// refusal is the form error a refused save shows ("" when it saved), HTML
// unescaped; other responses come back as their status and a short excerpt.
func refusal(rec *httptest.ResponseRecorder) string {
	if rec.Code == http.StatusSeeOther {
		return ""
	}
	body := rec.Body.String()
	const marker = `data-toast="error"`
	if i := strings.Index(body, marker); i >= 0 {
		rest := body[i:]
		if j := strings.Index(rest, ">"); j >= 0 {
			rest = rest[j+1:]
			if k := strings.Index(rest, "</div>"); k >= 0 {
				return html.UnescapeString(strings.TrimSpace(rest[:k]))
			}
		}
	}
	if len(body) > 300 {
		body = body[:300]
	}
	return fmt.Sprintf("HTTP %d: %s", rec.Code, body)
}

// The fake provider sees exactly the right create/update/delete calls for
// every transition: CNAME create without a server IP, CNAME → A, A → CNAME,
// target re-point, rename, an unchanged save, and delete.
func TestCNAMEProxyHostLifecycleTransitions(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerDefaults(t, "CNAME", "home.example.com", false) // and no public IP at all

	h, rec := c.create(t, "admin", c.hostForm("app.example.com", nil))
	if h == nil {
		t.Fatalf("create refused: %s", refusal(rec))
	}
	if loc := rec.Header().Get("Location"); !strings.HasSuffix(loc, "/deploying") {
		t.Errorf("a managed-DNS create should land on the deploying page, got %q", loc)
	}
	wantWrites(t, c.dns, "create", "create CNAME app.example.com home.example.com")
	h = c.host(t, h.ID)
	wantManaged(t, h, "CNAME", "home.example.com", 1)
	cnameID := h.DNSRecordID

	// An unchanged save touches nothing.
	if rec := c.update(t, "admin", h.ID, c.hostForm("app.example.com", nil)); rec.Code != http.StatusSeeOther {
		t.Fatalf("unchanged save refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "unchanged save")
	if got := c.host(t, h.ID).DNSRecordID; got != cnameID {
		t.Fatalf("record IDs changed on an unchanged save: %q → %q", cnameID, got)
	}

	// CNAME → A needs the server IP: refused, and the CNAME stays put
	// (the old record is only deleted once every check has passed).
	rec = c.update(t, "admin", h.ID, c.hostForm("app.example.com", url.Values{"dns_record_type": {"A"}}))
	if msg := refusal(rec); !strings.Contains(msg, "no public IP") {
		t.Fatalf("CNAME → A without an IP: %d %q", rec.Code, msg)
	}
	wantWrites(t, c.dns, "refused CNAME → A")
	wantManaged(t, c.host(t, h.ID), "CNAME", "home.example.com", 1)

	// With an IP: the CNAME goes, an A record comes.
	c.setServerIP(t, "203.0.113.10")
	if rec := c.update(t, "admin", h.ID, c.hostForm("app.example.com", url.Values{"dns_record_type": {"A"}})); rec.Code != http.StatusSeeOther {
		t.Fatalf("CNAME → A refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "CNAME → A", "delete "+cnameID, "create A app.example.com 203.0.113.10")
	h = c.host(t, h.ID)
	wantManaged(t, h, "A", "", 1)
	if h.DNSRecordType != "A" {
		t.Errorf("stored override = %q, want A", h.DNSRecordType)
	}
	aID := h.DNSRecordID

	// Back to the server default (CNAME): A goes, CNAME comes. CaddyUI's
	// own A record is not mistaken for someone else's by the name check.
	if rec := c.update(t, "admin", h.ID, c.hostForm("app.example.com", url.Values{"dns_record_type": {""}})); rec.Code != http.StatusSeeOther {
		t.Fatalf("A → CNAME refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "A → CNAME", "delete "+aID, "create CNAME app.example.com home.example.com")
	h = c.host(t, h.ID)
	wantManaged(t, h, "CNAME", "home.example.com", 1)

	// An administrator's per-host target re-points the CNAME.
	if rec := c.update(t, "admin", h.ID, c.hostForm("app.example.com", url.Values{"dns_cname_target": {"Other.Example.NET."}})); rec.Code != http.StatusSeeOther {
		t.Fatalf("target override refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "re-point", "delete "+h.DNSRecordID, "create CNAME app.example.com other.example.net")
	h = c.host(t, h.ID)
	wantManaged(t, h, "CNAME", "other.example.net", 1)
	if h.DNSCNAMETarget != "other.example.net" {
		t.Errorf("stored target = %q", h.DNSCNAMETarget)
	}

	// Adding a name: every old record goes, one CNAME per name comes.
	if rec := c.update(t, "admin", h.ID, c.hostForm("app.example.com, www.example.com", nil)); rec.Code != http.StatusSeeOther {
		t.Fatalf("rename refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "add a name", "delete "+h.DNSRecordID,
		"create CNAME app.example.com other.example.net", "create CNAME www.example.com other.example.net")
	h = c.host(t, h.ID)
	wantManaged(t, h, "CNAME", "other.example.net", 2)

	// Turning record creation off removes them; the zone stays for DNS-01.
	form := c.hostForm("app.example.com, www.example.com", nil)
	form.Del("dns_create_record")
	if rec := c.update(t, "admin", h.ID, form); rec.Code != http.StatusSeeOther {
		t.Fatalf("DNS-01-only save refused: %s", refusal(rec))
	}
	ids := splitDNSRecordIDs(h.DNSRecordID)
	wantWrites(t, c.dns, "DNS-01 only", "delete "+ids[0], "delete "+ids[1])
	if got := c.host(t, h.ID); got.DNSRecordID != "" || got.DNSProvider != c.dns.id {
		t.Errorf("after DNS-01 only: records %q provider %q", got.DNSRecordID, got.DNSProvider)
	}

	// On again, then delete the host: its records go with it.
	if rec := c.update(t, "admin", h.ID, c.hostForm("app.example.com", nil)); rec.Code != http.StatusSeeOther {
		t.Fatalf("re-enable refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "re-enable", "create CNAME app.example.com other.example.net")
	h = c.host(t, h.ID)
	if rec := c.do(t, "admin", http.MethodPost, "/proxy-hosts/"+strconv.FormatInt(h.ID, 10)+"/delete", url.Values{}); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", rec.Code)
	}
	wantWrites(t, c.dns, "delete", "delete "+h.DNSRecordID)
	if left := c.dns.records(); len(left) != 0 {
		t.Errorf("records left in the zone: %+v", left)
	}
}

// CaddyUI never deletes or overwrites a record it did not create, and never
// writes a CNAME next to one.
func TestCNAMERespectsRecordOwnership(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerDefaults(t, "CNAME", "home.example.com", false)

	// A foreign TXT at the name: the save is refused before anything is written.
	txt := c.dns.seed("app.example.com", "TXT", "google-site-verification=secret")
	h, rec := c.create(t, "admin", c.hostForm("app.example.com", nil))
	if h != nil {
		t.Fatal("a CNAME was saved next to a foreign TXT record")
	}
	msg := refusal(rec)
	if !strings.Contains(msg, "already has a TXT record that CaddyUI doesn't recognise") || strings.Contains(msg, "google-site-verification") {
		t.Errorf("refusal should name the record type and not its content: %q", msg)
	}
	wantWrites(t, c.dns, "foreign TXT")
	_ = txt

	// A failed lookup refuses too, rather than writing blind.
	c.dns.findErr = errors.New("provider down (token=SHOULD-NOT-LEAK)")
	_, rec = c.create(t, "admin", c.hostForm("lookup.example.com", nil))
	if msg := refusal(rec); !strings.Contains(msg, "Could not check the existing DNS records for lookup.example.com") || strings.Contains(msg, "SHOULD-NOT-LEAK") {
		t.Errorf("lookup failure: %q", msg)
	}
	c.dns.findErr = nil
	wantWrites(t, c.dns, "lookup failure")

	// An A-record host CaddyUI manages converts to CNAME even when the
	// provider's lookup IDs differ from its create IDs (Route 53-style):
	// type + content still identify the record as CaddyUI's own.
	c.setServerIP(t, "203.0.113.10")
	h, rec = c.create(t, "admin", c.hostForm("own.example.com", url.Values{"dns_record_type": {"A"}}))
	if h == nil {
		t.Fatalf("A host refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "A host", "create A own.example.com 203.0.113.10")
	h = c.host(t, h.ID)
	c.dns.lookupIDPrefix = "lookup-"
	if rec := c.update(t, "admin", h.ID, c.hostForm("own.example.com", url.Values{"dns_record_type": {""}})); rec.Code != http.StatusSeeOther {
		t.Fatalf("own A → CNAME refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "own A → CNAME", "delete "+h.DNSRecordID, "create CNAME own.example.com home.example.com")
	c.dns.lookupIDPrefix = ""

	// Someone else's A record next to CaddyUI's own: converting would need
	// to remove it, so the save is refused and CaddyUI's A stays.
	h2, rec := c.create(t, "admin", c.hostForm("shared.example.com", url.Values{"dns_record_type": {"A"}}))
	if h2 == nil {
		t.Fatalf("A host refused: %s", refusal(rec))
	}
	c.dns.take()
	foreignA := c.dns.seed("shared.example.com", "A", "198.51.100.7")
	h2 = c.host(t, h2.ID)
	rec = c.update(t, "admin", h2.ID, c.hostForm("shared.example.com", url.Values{"dns_record_type": {"CNAME"}}))
	if msg := refusal(rec); !strings.Contains(msg, "already has an A record that CaddyUI doesn't recognise") {
		t.Fatalf("conversion next to a foreign A: %d %q", rec.Code, msg)
	}
	wantWrites(t, c.dns, "refused conversion")
	if got := c.host(t, h2.ID); got.DNSRecordID != h2.DNSRecordID || got.DNSRecordType != "A" {
		t.Errorf("a refused save changed the host: records %q type %q", got.DNSRecordID, got.DNSRecordType)
	}

	// Deleting that host removes only CaddyUI's record.
	c.do(t, "admin", http.MethodPost, "/proxy-hosts/"+strconv.FormatInt(h2.ID, 10)+"/delete", url.Values{})
	wantWrites(t, c.dns, "delete", "delete "+h2.DNSRecordID)
	found := false
	for _, r := range c.dns.records() {
		if r.ID == foreignA || r.ID == txt {
			found = true
		}
	}
	if !found {
		t.Error("a record CaddyUI did not create was removed")
	}

	// Last line: a foreign record appearing after the save-time check
	// (a race) is still not written next to.
	h3 := &models.ProxyHost{ID: 999, ServerID: 1, Domains: "race.example.com", DNSProvider: c.dns.id, DNSProfileID: c.profile, DNSZoneID: fakeZoneID, DNSZoneName: fakeZoneName}
	c.dns.seed("race.example.com", "MX", "10 mail.example.com")
	c.s.dnsCreateProxyRecords(1, h3.ID, h3, nil, nil)
	wantWrites(t, c.dns, "race")
}

// A cloned host does not share its source's record IDs: deleting the copy
// must not delete the source's live records.
func TestCNAMECloneDoesNotShareRecordOwnership(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerDefaults(t, "CNAME", "home.example.com", false)
	h, rec := c.create(t, "admin", c.hostForm("src.example.com", nil))
	if h == nil {
		t.Fatalf("create refused: %s", refusal(rec))
	}
	h = c.host(t, h.ID)
	c.dns.take()
	rec = c.do(t, "admin", http.MethodPost, "/proxy-hosts/"+strconv.FormatInt(h.ID, 10)+"/clone", url.Values{})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("clone: %d %s", rec.Code, refusal(rec))
	}
	var cloneID int64
	var cloneRecords, cloneManaged string
	if err := c.db.QueryRow(`SELECT id, dns_record_id, dns_managed_type FROM proxy_hosts WHERE id != ?`, h.ID).Scan(&cloneID, &cloneRecords, &cloneManaged); err != nil {
		t.Fatal(err)
	}
	if cloneRecords != "" || cloneManaged != "" {
		t.Fatalf("the clone claims the source's records: %q (%q)", cloneRecords, cloneManaged)
	}
	c.do(t, "admin", http.MethodPost, "/proxy-hosts/"+strconv.FormatInt(cloneID, 10)+"/delete", url.Values{})
	wantWrites(t, c.dns, "delete clone")
	if len(c.dns.records()) != 1 {
		t.Errorf("the source's record went with the clone: %+v", c.dns.records())
	}
}

// The zone apex can't be a CNAME except where the provider flattens it
// (Cloudflare); an A record at the apex is unaffected.
func TestCNAMEApex(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerDefaults(t, "CNAME", "home.example.com", false)
	_, rec := c.create(t, "admin", c.hostForm("example.com", nil))
	if msg := refusal(rec); !strings.Contains(msg, "is the apex of the zone") || !strings.Contains(msg, "Cloudflare") {
		t.Fatalf("apex CNAME on a non-flattening provider: %d %q", rec.Code, msg)
	}
	// A multi-name host is refused when any name is the apex.
	_, rec = c.create(t, "admin", c.hostForm("www.example.com, example.com", nil))
	if !strings.Contains(refusal(rec), "is the apex of the zone") {
		t.Fatalf("multi-name host with the apex was accepted")
	}
	wantWrites(t, c.dns, "apex refused")

	// The documented way out: record type A for the apex host.
	c.setServerIP(t, "203.0.113.10")
	h, rec := c.create(t, "admin", c.hostForm("example.com", url.Values{"dns_record_type": {"A"}}))
	if h == nil {
		t.Fatalf("A at the apex refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "apex A", "create A example.com 203.0.113.10")

	// Cloudflare-style provider: the apex CNAME is written.
	cf := newCNAMEEnv(t, fakeDNSApex)
	cf.setServerDefaults(t, "CNAME", "home.example.net", false)
	if h, rec := cf.create(t, "admin", cf.hostForm("example.com", nil)); h == nil {
		t.Fatalf("apex CNAME on a flattening provider refused: %s", refusal(rec))
	}
	wantWrites(t, cf.dns, "flattened apex", "create CNAME example.com home.example.net")
}

func TestCNAMETargetAndProviderValidation(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerDefaults(t, "CNAME", "home.example.com", false)
	for _, tc := range []struct {
		name, domains string
		extra         url.Values
		want          string
	}{
		{"loop", "home.example.com", nil, "can't be a CNAME pointing at itself"},
		{"loop via override", "app.example.com", url.Values{"dns_cname_target": {"APP.example.com."}}, "can't be a CNAME pointing at itself"},
		{"IP literal", "app.example.com", url.Values{"dns_cname_target": {"203.0.113.10"}}, "is an IP address"},
		{"IPv6 literal", "app.example.com", url.Values{"dns_cname_target": {"2001:db8::1"}}, "is an IP address"},
		{"not a host name", "app.example.com", url.Values{"dns_cname_target": {"https://home.example.com/"}}, "not a valid host name"},
		{"single label", "app.example.com", url.Values{"dns_cname_target": {"home"}}, "not a fully qualified host name"},
		{"unknown type", "app.example.com", url.Values{"dns_record_type": {"MX"}}, "Unknown DNS record type"},
	} {
		_, rec := c.create(t, "admin", c.hostForm(tc.domains, tc.extra))
		if msg := refusal(rec); !strings.Contains(msg, tc.want) {
			t.Errorf("%s: %d %q, want %q", tc.name, rec.Code, msg, tc.want)
		}
	}
	wantWrites(t, c.dns, "validation")

	// No target configured anywhere.
	c.setServerDefaults(t, "", "", false)
	_, rec := c.create(t, "admin", c.hostForm("app.example.com", url.Values{"dns_record_type": {"CNAME"}}))
	if !strings.Contains(refusal(rec), "no CNAME target is set") {
		t.Errorf("CNAME without a target: %q", refusal(rec))
	}

	// A provider that can't write CNAMEs is refused cleanly.
	n := newCNAMEEnv(t, fakeDNSNoCNAME)
	n.setServerDefaults(t, "CNAME", "home.example.com", false)
	_, rec = n.create(t, "admin", n.hostForm("app.example.com", nil))
	if msg := refusal(rec); !strings.Contains(msg, "can't create CNAME records") {
		t.Errorf("provider without CNAME: %q", msg)
	}
	wantWrites(t, n.dns, "no CNAME provider")
}

// Non-admin accounts never choose a CNAME target, and choose the record type
// only where the administrator allows it. Enforced server-side: forged form
// fields, Settings, and the import path.
func TestCNAMENonAdminEnforcement(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerDefaults(t, "CNAME", "home.example.com", false)

	// A forged target and type are ignored: the host gets the server's CNAME.
	h, rec := c.create(t, "alice", c.hostForm("alice.example.com", url.Values{
		"dns_record_type": {"A"}, "dns_cname_target": {"attacker.example.org"}}))
	if h == nil {
		t.Fatalf("tenant create refused: %s", refusal(rec))
	}
	if h.DNSRecordType != "" || h.DNSCNAMETarget != "" {
		t.Fatalf("tenant stored type %q target %q", h.DNSRecordType, h.DNSCNAMETarget)
	}
	wantWrites(t, c.dns, "tenant create", "create CNAME alice.example.com home.example.com")

	// Editing with a forged target changes nothing.
	if rec := c.update(t, "alice", h.ID, c.hostForm("alice.example.com", url.Values{"dns_cname_target": {"attacker.example.org"}})); rec.Code != http.StatusSeeOther {
		t.Fatalf("tenant edit refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "tenant forged edit")
	if got := c.host(t, h.ID); got.DNSCNAMETarget != "" || managedDNSRecordSpec(got).Content != "home.example.com" {
		t.Fatalf("tenant edit moved the target: %q / %+v", got.DNSCNAMETarget, managedDNSRecordSpec(got))
	}

	// An administrator's per-host target survives the tenant's next edit.
	if rec := c.update(t, "admin", h.ID, c.hostForm("alice.example.com", url.Values{"dns_cname_target": {"alice-ddns.example.net"}})); rec.Code != http.StatusSeeOther {
		t.Fatalf("admin override refused: %s", refusal(rec))
	}
	c.dns.take()
	if rec := c.update(t, "alice", h.ID, c.hostForm("alice.example.com", url.Values{"dns_cname_target": {""}, "dns_record_type": {"A"}})); rec.Code != http.StatusSeeOther {
		t.Fatalf("tenant edit refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "tenant edit after admin override")
	if got := c.host(t, h.ID); got.DNSCNAMETarget != "alice-ddns.example.net" || got.DNSRecordType != "" {
		t.Fatalf("tenant cleared the admin's choice: target %q type %q", got.DNSCNAMETarget, got.DNSRecordType)
	}

	// With the administrator's permission the tenant picks the type, still
	// not the target.
	c.setServerIP(t, "203.0.113.10")
	c.setServerDefaults(t, "CNAME", "home.example.com", true)
	if rec := c.update(t, "alice", h.ID, c.hostForm("alice.example.com", url.Values{"dns_record_type": {"A"}, "dns_cname_target": {"attacker.example.org"}})); rec.Code != http.StatusSeeOther {
		t.Fatalf("permitted tenant type change refused: %s", refusal(rec))
	}
	got := c.host(t, h.ID)
	if got.DNSRecordType != "A" || got.DNSCNAMETarget != "alice-ddns.example.net" {
		t.Fatalf("permitted tenant change: type %q target %q", got.DNSRecordType, got.DNSCNAMETarget)
	}
	wantManaged(t, got, "A", "", 1)

	// Settings → DNS is administrator-only.
	rec = c.do(t, "alice", http.MethodPost, "/settings", url.Values{"settings_section": {"dns"},
		"server_dns_defaults_1": {"1"}, "server_dns_record_type_1": {"CNAME"}, "server_dns_cname_target_1": {"attacker.example.org"}, "server_dns_tenant_record_type_1": {"on"}})
	if rec.Code != http.StatusForbidden {
		t.Errorf("tenant Settings post → %d, want 403", rec.Code)
	}
	if _, target, _ := c.s.serverDNSDefaults(1); target != "home.example.com" {
		t.Fatalf("a tenant changed the server target to %q", target)
	}

	// An imported host file cannot carry a target or a managed-record claim.
	body, ct := multipartUpload(t, "config_file", `{"Domains":"imp.example.com","ForwardScheme":"http","ForwardHost":"203.0.113.9","ForwardPort":80,
		"DNSRecordType":"CNAME","DNSCNAMETarget":"attacker.example.org","DNSManagedType":"CNAME","DNSManagedTarget":"attacker.example.org"}`)
	req := httptest.NewRequest(http.MethodPost, "/proxy-hosts/import", body)
	req.Header.Set("Content-Type", ct)
	c.attachSession(req, "alice")
	irec := httptest.NewRecorder()
	c.h.ServeHTTP(irec, req)
	if irec.Code != http.StatusSeeOther {
		t.Fatalf("import → %d: %s", irec.Code, irec.Body.String())
	}
	var rt, tg, mt, mg string
	if err := c.db.QueryRow(`SELECT dns_record_type, dns_cname_target, dns_managed_type, dns_managed_target FROM proxy_hosts WHERE domains='imp.example.com'`).Scan(&rt, &tg, &mt, &mg); err != nil {
		t.Fatal(err)
	}
	if rt != "" || tg != "" || mt != "" || mg != "" {
		t.Errorf("imported DNS record state survived: %q %q %q %q", rt, tg, mt, mg)
	}
}

// Changing a server's default re-points the hosts that inherit it, leaves
// overrides alone, and the IP-retarget job leaves CNAMEs alone.
func TestCNAMEServerDefaultsReconcileAndRetarget(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	inherit, rec := c.create(t, "admin", c.hostForm("inherit.example.com", nil))
	if inherit == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	pinned, rec := c.create(t, "admin", c.hostForm("pinned.example.com", url.Values{"dns_record_type": {"A"}}))
	if pinned == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "A hosts", "create A inherit.example.com 203.0.113.10", "create A pinned.example.com 203.0.113.10")
	inherit, pinned = c.host(t, inherit.ID), c.host(t, pinned.ID)

	settings := func(extra url.Values) *httptest.ResponseRecorder {
		form := url.Values{"settings_section": {"dns"}, "server_ip_1": {"203.0.113.10"}, "server_dns_defaults_1": {"1"}}
		for k, v := range extra {
			form[k] = v
		}
		return c.do(t, "admin", http.MethodPost, "/settings", form)
	}

	// Invalid input refuses the whole save.
	for _, bad := range []url.Values{
		{"server_dns_record_type_1": {"CNAME"}},
		{"server_dns_record_type_1": {"CNAME"}, "server_dns_cname_target_1": {"203.0.113.99"}},
		{"server_dns_record_type_1": {"TXT"}},
	} {
		if rec := settings(bad); rec.Code != http.StatusBadRequest {
			t.Errorf("settings %v → %d, want 400", bad, rec.Code)
		}
	}
	wantWrites(t, c.dns, "refused settings")
	if rt, _, _ := c.s.serverDNSDefaults(1); rt != "A" {
		t.Fatalf("a refused save changed the default to %q", rt)
	}

	// A → CNAME: the inheriting host converts, the pinned one stays.
	if rec := settings(url.Values{"server_dns_record_type_1": {"CNAME"}, "server_dns_cname_target_1": {"Home.Example.com"}, "server_dns_tenant_record_type_1": {"on"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("settings save: %d %s", rec.Code, refusal(rec))
	}
	wantWrites(t, c.dns, "default → CNAME", "delete "+inherit.DNSRecordID, "create CNAME inherit.example.com home.example.com")
	if rt, target, tenant := c.s.serverDNSDefaults(1); rt != "CNAME" || target != "home.example.com" || !tenant {
		t.Fatalf("stored defaults = %q %q %v", rt, target, tenant)
	}
	inherit = c.host(t, inherit.ID)
	wantManaged(t, inherit, "CNAME", "home.example.com", 1)

	// A new public IP retargets the A record only.
	if rec := settings(url.Values{"server_ip_1": {"203.0.113.20"}, "server_dns_record_type_1": {"CNAME"}, "server_dns_cname_target_1": {"home.example.com"}, "server_dns_tenant_record_type_1": {"on"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("settings save: %d", rec.Code)
	}
	wantWrites(t, c.dns, "IP change", "delete "+pinned.DNSRecordID, "create A pinned.example.com 203.0.113.20")
	wantManaged(t, c.host(t, inherit.ID), "CNAME", "home.example.com", 1)

	// A new target re-points the CNAME.
	if rec := settings(url.Values{"server_ip_1": {"203.0.113.20"}, "server_dns_record_type_1": {"CNAME"}, "server_dns_cname_target_1": {"ddns.example.net"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("settings save: %d", rec.Code)
	}
	wantWrites(t, c.dns, "target change", "delete "+inherit.DNSRecordID, "create CNAME inherit.example.com ddns.example.net")

	// A reconcile never writes next to someone else's record: the host
	// keeps its current CNAME.
	inherit = c.host(t, inherit.ID)
	c.dns.seed("inherit.example.com", "TXT", "v=spf1 -all")
	if rec := settings(url.Values{"server_ip_1": {"203.0.113.20"}, "server_dns_record_type_1": {"CNAME"}, "server_dns_cname_target_1": {"other.example.net"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("settings save: %d", rec.Code)
	}
	wantWrites(t, c.dns, "blocked reconcile")
	wantManaged(t, c.host(t, inherit.ID), "CNAME", "ddns.example.net", 1)

	// Back to A: needs the IP, which is set.
	c.dns.recs = c.dns.recs[:0]
	c.dns.recs = append(c.dns.recs, dns.Record{ID: inherit.DNSRecordID, Name: "inherit.example.com", Type: "CNAME", Content: "ddns.example.net"})
	if rec := settings(url.Values{"server_ip_1": {"203.0.113.20"}, "server_dns_record_type_1": {"A"}, "server_dns_cname_target_1": {""}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("settings save: %d", rec.Code)
	}
	wantWrites(t, c.dns, "default → A", "delete "+inherit.DNSRecordID, "create A inherit.example.com 203.0.113.20")
	if rt, target, tenant := c.s.serverDNSDefaults(1); rt != "A" || target != "" || tenant {
		t.Fatalf("stored defaults = %q %q %v", rt, target, tenant)
	}
}

// Upgrade: a host from before issue #179 (no record type stored) keeps
// exactly today's A-record behaviour: no record change on save, and the IP
// retarget still moves it.
func TestCNAMEUpgradeKeepsLegacyARecords(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	rec, _ := c.dns.CreateRecord(dns.Zone{ID: fakeZoneID, Name: fakeZoneName}, "legacy.example.com", "203.0.113.10", "A", 0)
	id, err := models.CreateProxyHost(c.db, 1, 0, &models.ProxyHost{Domains: "legacy.example.com", ForwardScheme: "http", ForwardHost: "203.0.113.50", ForwardPort: 8080, Enabled: true,
		DNSProvider: c.dns.id, DNSZoneID: fakeZoneID, DNSZoneName: fakeZoneName, DNSRecordID: rec.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := models.UpdateProxyHostDNSProfile(c.db, id, c.profile); err != nil {
		t.Fatal(err)
	}
	c.dns.take()
	h := c.host(t, id)
	if h.DNSManagedType != "" || h.DNSRecordType != "" {
		t.Fatalf("a legacy row reads type %q / %q", h.DNSManagedType, h.DNSRecordType)
	}
	if r := c.update(t, "admin", id, c.hostForm("legacy.example.com", nil)); r.Code != http.StatusSeeOther {
		t.Fatalf("legacy save refused: %s", refusal(r))
	}
	wantWrites(t, c.dns, "legacy unchanged save")
	if got := c.host(t, id).DNSRecordID; got != rec.ID {
		t.Fatalf("legacy record IDs changed: %q", got)
	}
	c.s.dnsUpdateAllRecords(1, "203.0.113.10", "203.0.113.30")
	wantWrites(t, c.dns, "legacy retarget", "delete "+rec.ID, "create A legacy.example.com 203.0.113.30")
}

// The form shows the record controls to whoever may use them, and the
// Settings page and deploying page render the new pieces.
func TestCNAMEFormsRender(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerDefaults(t, "CNAME", "home.example.com", false)

	admin := c.do(t, "admin", http.MethodGet, "/proxy-hosts/new?mode=advanced", nil).Body.String()
	for _, want := range []string{`name="dns_record_type"`, `name="dns_cname_target"`, `placeholder="home.example.com"`,
		"Records for this server are CNAMEs pointing at", "Create public DNS records (A or CNAME)", `data-default-type="CNAME"`} {
		if !strings.Contains(admin, want) {
			t.Errorf("admin form is missing %q", want)
		}
	}
	// The guided workflow (the default for a new host) renders the same section.
	if guided := c.do(t, "admin", http.MethodGet, "/proxy-hosts/new", nil).Body.String(); !strings.Contains(guided, `name="dns_record_type"`) || !strings.Contains(guided, `name="dns_cname_target"`) {
		t.Error("guided new-host form is missing the record controls")
	}
	alice := c.do(t, "alice", http.MethodGet, "/proxy-hosts/new?mode=advanced", nil).Body.String()
	if strings.Contains(alice, `name="dns_cname_target"`) || strings.Contains(alice, `name="dns_record_type"`) {
		t.Error("a tenant without the permission sees record controls")
	}
	if !strings.Contains(alice, "CNAME → home.example.com") || !strings.Contains(alice, "set by your administrator") {
		t.Error("a tenant is not told what record the host gets")
	}
	c.setServerDefaults(t, "CNAME", "home.example.com", true)
	alice = c.do(t, "alice", http.MethodGet, "/proxy-hosts/new?mode=advanced", nil).Body.String()
	if !strings.Contains(alice, `name="dns_record_type"`) || strings.Contains(alice, `name="dns_cname_target"`) {
		t.Error("a permitted tenant should get the type picker but never the target field")
	}
	for _, raw := range []string{"proxy.dns.", "settings.dns.record"} {
		if strings.Contains(admin, raw) || strings.Contains(alice, raw) {
			t.Errorf("a raw translation key (%s…) leaked into the form", raw)
		}
	}

	page := c.do(t, "admin", http.MethodGet, "/settings/dns", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("settings page → %d", page.Code)
	}
	body := page.Body.String()
	for _, want := range []string{`name="server_dns_defaults_1"`, `name="server_dns_record_type_1"`, `<option value="CNAME" selected>`,
		`name="server_dns_cname_target_1" value="home.example.com"`, `name="server_dns_tenant_record_type_1" checked`, "Default record type"} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page is missing %q", want)
		}
	}

	h, rec := c.create(t, "admin", c.hostForm("app.example.com", nil))
	if h == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	edit := c.do(t, "admin", http.MethodGet, "/proxy-hosts/"+strconv.FormatInt(h.ID, 10)+"/edit", nil).Body.String()
	if !strings.Contains(edit, "CNAME record active →") {
		t.Error("edit form does not show the active CNAME")
	}
	dep := c.do(t, "admin", http.MethodGet, "/proxy-hosts/"+strconv.FormatInt(h.ID, 10)+"/deploying", nil).Body.String()
	if !strings.Contains(dep, "CNAME record pointing at") || !strings.Contains(dep, `var cnameTarget = "home.example.com"`) || !strings.Contains(dep, `var expectedIP  = ""`) {
		t.Error("deploying page does not describe the CNAME")
	}
}

// The deploy check treats a CNAME as ready once the name answers with the
// target's addresses, whatever the configured server IP says.
func TestCNAMEDeployStatusFollowsTheTarget(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10") // stale: the DDNS name moved on
	c.setServerDefaults(t, "CNAME", "home.example.com", false)
	if err := models.SetSetting(c.db, settingDNSVerifyResolver, "192.0.2.53:53"); err != nil {
		t.Fatal(err)
	}
	answers := map[string][]string{"app.example.com": {"198.51.100.4"}, "home.example.com": {"198.51.100.4"}}
	orig := plainDNSLookup
	t.Cleanup(func() { plainDNSLookup = orig })
	plainDNSLookup = func(server, fqdn string) ([]string, bool, error) {
		return answers[fqdn], len(answers[fqdn]) == 0, nil
	}
	h, rec := c.create(t, "admin", c.hostForm("app.example.com", nil))
	if h == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	_, _ = c.db.Exec(`UPDATE proxy_hosts SET ssl_enabled=0 WHERE id=?`, h.ID)
	status := func() map[string]any {
		r := c.do(t, "admin", http.MethodGet, "/api/proxy-hosts/"+strconv.FormatInt(h.ID, 10)+"/deploy-status", nil)
		var m map[string]any
		_ = json.Unmarshal(r.Body.Bytes(), &m)
		return m
	}
	if m := status(); m["dns_ready"] != true || m["cname_target"] != "home.example.com" || m["expected_ip"] != "" {
		t.Fatalf("status = %v", m)
	}
	answers["app.example.com"] = []string{"192.0.2.99"} // not (yet) the target's address
	if m := status(); m["dns_ready"] != false {
		t.Fatalf("status with a different address = %v", m)
	}
}

// The DDNS target name is the administrator's: a tenant can't put a managed
// record there, and the CNAME pre-flight lookup doesn't show a tenant the
// contents of records it can't touch anyway.
func TestCNAMETenantCannotTouchTheTargetName(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	c.setServerDefaults(t, "CNAME", "home.example.com", true)

	_, rec := c.create(t, "alice", c.hostForm("home.example.com", url.Values{"dns_record_type": {"A"}}))
	if msg := refusal(rec); !strings.Contains(msg, "is a CNAME target other hosts point at") {
		t.Fatalf("tenant A record at the target name: %d %q", rec.Code, msg)
	}
	wantWrites(t, c.dns, "tenant at the target name")
	// DNS-01 only (no public record) is not a DNS problem.
	form := c.hostForm("home.example.com", nil)
	form.Del("dns_create_record")
	if h, rec := c.create(t, "alice", form); h == nil {
		t.Fatalf("tenant DNS-01-only host refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "tenant DNS-01 only")
	// An administrator may manage that record (it's their DDNS name).
	if r := c.do(t, "admin", http.MethodPost, "/proxy-hosts/1/delete", url.Values{}); r.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d", r.Code)
	}
	if h, rec := c.create(t, "admin", c.hostForm("home.example.com", url.Values{"dns_record_type": {"A"}})); h == nil {
		t.Fatalf("admin A record at the target name refused: %s", refusal(rec))
	}
	wantWrites(t, c.dns, "admin at the target name", "create A home.example.com 203.0.113.10")

	c.dns.seed("app.example.com", "TXT", "verification-token-123")
	c.dns.seed("app.example.com", "A", "198.51.100.1")
	check := func(who string) []dns.Record {
		r := c.do(t, who, http.MethodGet, "/api/dns-zones/check-record?provider="+c.dns.id+"&profile="+c.profile+"&zone="+fakeZoneID+"&zone_name="+fakeZoneName+"&fqdn=app.example.com&type=CNAME", nil)
		var out struct {
			OK      bool         `json:"ok"`
			Records []dns.Record `json:"records"`
		}
		if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil || !out.OK {
			t.Fatalf("%s check-record: %s", who, r.Body.String())
		}
		return out.Records
	}
	for _, who := range []string{"admin", "alice"} {
		recs := check(who)
		if len(recs) != 2 {
			t.Fatalf("%s: a CNAME check must list every record at the name, got %+v", who, recs)
		}
		for _, r := range recs {
			switch {
			case r.Type == "TXT" && r.Content != "":
				t.Errorf("%s sees the TXT content %q (review round 2: free-text record contents are never sent)", who, r.Content)
			case r.Type == "A" && r.Content != "198.51.100.1":
				t.Errorf("%s: A content = %q (unchanged behaviour expected)", who, r.Content)
			}
		}
	}
	// Without type=CNAME the check is unchanged: only A/AAAA/CNAME count.
	r := c.do(t, "alice", http.MethodGet, "/api/dns-zones/check-record?provider="+c.dns.id+"&profile="+c.profile+"&zone="+fakeZoneID+"&zone_name="+fakeZoneName+"&fqdn=app.example.com", nil)
	if strings.Contains(r.Body.String(), "TXT") {
		t.Errorf("an A-record check now reports TXT records: %s", r.Body.String())
	}
}

// The record type is DNS-only: a host's generated Caddy config — its route
// and the DNS-01 automation policy that issues its certificate — is the
// same byte for byte whether its public record is an A or a CNAME. Real
// Caddy accepts that config: routes with any caddy on PATH, the DNS-01
// policy too when that caddy has the Cloudflare DNS module (the
// applegater/caddyui-caddy image's binary, via CADDYUI_TEST_CADDY_DNS_BIN).
func TestCNAMEDoesNotChangeGeneratedCaddyConfig(t *testing.T) {
	e := newSecEnv(t)
	if err := models.SetSetting(e.db, settingCFAPIToken, strings.Repeat("x", 40)); err != nil { // never used: no API call is made
		t.Fatal(err)
	}
	base := models.ProxyHost{ID: 7, ServerID: 1, Domains: "app.example.com, www.example.com", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080,
		Enabled: true, SSLEnabled: true, SSLForced: true, HTTP2Support: true,
		DNSProvider: dns.Cloudflare, DNSZoneID: "zone-1", DNSZoneName: "example.com", DNSRecordID: "r1,r2"}
	a, cname := base, base
	a.DNSManagedType = "A"
	cname.DNSRecordType, cname.DNSCNAMETarget, cname.DNSManagedType, cname.DNSManagedTarget = "CNAME", "home.example.com", "CNAME", "home.example.com"

	build := func(p models.ProxyHost) ([]byte, []byte) {
		routes, err := json.Marshal(e.s.buildHTTPRoutes([]models.ProxyHost{p}, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		pols, err := json.Marshal(e.s.buildDNSAutomationPolicies([]models.ProxyHost{p}, nil, nil, nil))
		if err != nil {
			t.Fatal(err)
		}
		return routes, pols
	}
	routesA, polA := build(a)
	routesC, polC := build(cname)
	if string(routesA) != string(routesC) || string(polA) != string(polC) {
		t.Fatalf("the record type changed the generated config:\nA:     %s\n       %s\nCNAME: %s\n       %s", routesA, polA, routesC, polC)
	}
	if !strings.Contains(string(polA), `"cloudflare"`) || !strings.Contains(string(polA), "app.example.com") {
		t.Fatalf("DNS-01 policy missing for the host: %s", polA)
	}

	bin := os.Getenv("CADDYUI_TEST_CADDY_DNS_BIN")
	if bin == "" {
		bin, _ = exec.LookPath("caddy")
	}
	if bin == "" {
		t.Log("no caddy binary; generated config compared only")
		return
	}
	cfg := map[string]any{"admin": map[string]any{"disabled": true}, "apps": map[string]any{"http": map[string]any{"servers": map[string]any{
		"srv0": map[string]any{"listen": []any{"127.0.0.1:0"}, "routes": json.RawMessage(routesC)}}}}}
	mods, _ := exec.Command(bin, "list-modules").Output()
	withDNS := strings.Contains(string(mods), "dns.providers.cloudflare")
	if withDNS {
		cfg["apps"].(map[string]any)["tls"] = map[string]any{"automation": map[string]any{"policies": json.RawMessage(polC)}}
	} else {
		t.Logf("%s has no Cloudflare DNS module; validating the routes only", bin)
	}
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(t.TempDir(), "caddy.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "validate", "--config", path)
	cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+t.TempDir(), "XDG_CONFIG_HOME="+t.TempDir(), "HOME="+t.TempDir())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("caddy validate (DNS-01 policy included: %v): %v\n%s", withDNS, err, out)
	}
	t.Logf("caddy validate accepted the CNAME host's config (DNS-01 policy included: %v)", withDNS)
}
