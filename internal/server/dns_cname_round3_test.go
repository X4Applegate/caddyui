// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #179, review round 3. Same in-memory provider: no provider API is
// ever called.

// simulateSave rewrites a host's record IDs the way a concurrent save would.
func (c *cnameEnv) simulateSave(t *testing.T, id int64, recordID string) func() {
	return func() {
		if _, err := c.db.Exec(`UPDATE proxy_hosts SET dns_record_id = ? WHERE id = ?`, recordID, id); err != nil {
			t.Error(err)
		}
	}
}

// Item 2: the re-point job stores its result only while the row still
// holds what it read; a save that landed meanwhile wins, and the job's own
// new record is removed again.
func TestCNAMERepointLosesToAConcurrentSave(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	h, rec := c.create(t, "admin", c.hostForm("app.example.com", nil))
	if h == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	h = c.host(t, h.ID)
	c.dns.take()
	c.dns.onCreate = c.simulateSave(t, h.ID, "saved-by-user")
	if r := c.settingsDNS(t, "admin", url.Values{"server_ip_1": {"203.0.113.10"}, "server_dns_record_type_1": {"CNAME"}, "server_dns_cname_target_1": {"home.example.com"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("settings: %d", r.Code)
	}
	calls := writes(c.dns.take())
	// delete the old A, create the CNAME, then remove that CNAME again.
	if len(calls) != 3 || calls[0] != "delete "+h.DNSRecordID || !strings.HasPrefix(calls[1], "create CNAME app.example.com") || !strings.HasPrefix(calls[2], "delete r") {
		t.Fatalf("provider writes = %q", calls)
	}
	got := c.host(t, h.ID)
	if got.DNSRecordID != "saved-by-user" || got.DNSManagedType == "CNAME" || got.DNSRecordProblem != "" {
		t.Fatalf("the job overwrote the save: records %q managed %q problem %q", got.DNSRecordID, got.DNSManagedType, got.DNSRecordProblem)
	}
	if a := c.activity(t, "dns_record"); len(a) != 1 || !strings.Contains(a[0], "A save changed this entry's DNS records") || !strings.Contains(a[0], "removed again") {
		t.Fatalf("activity = %q", a)
	}
}

// Items 2 and 3: the IP-retarget job also loses to a concurrent save, and a
// failed create after the delete keeps the row's managed DNS (provider,
// zone, a problem, an Activity log entry) so a retry restores it.
func TestCNAMERetargetKeepsManagedDNSAndLosesToASave(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	h, rec := c.create(t, "admin", c.hostForm("app.example.com", nil))
	if h == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	h = c.host(t, h.ID)
	c.dns.take()

	// The create at the new IP fails: managed DNS is kept, with a problem.
	c.dns.createErrFor = map[string]bool{"app.example.com": true}
	if r := c.settingsDNS(t, "admin", url.Values{"server_ip_1": {"203.0.113.20"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("settings: %d", r.Code)
	}
	wantWrites(t, c.dns, "retarget with a failing create", "delete "+h.DNSRecordID, "create A app.example.com 203.0.113.20")
	got := c.host(t, h.ID)
	if got.DNSProvider != c.dns.id || got.DNSZoneID != fakeZoneID || got.DNSRecordID != "" || !strings.Contains(got.DNSRecordProblem, "No A record for app.example.com") {
		t.Fatalf("after a failed retarget: provider %q zone %q records %q problem %q", got.DNSProvider, got.DNSZoneID, got.DNSRecordID, got.DNSRecordProblem)
	}
	if a := c.activity(t, "dns_record"); len(a) != 1 || !strings.Contains(a[0], "|0|app.example.com: No A record") {
		t.Fatalf("activity = %q", a)
	}
	// Retry re-point restores it.
	c.dns.createErrFor = nil
	if r := c.do(t, "admin", http.MethodPost, "/settings/dns/repoint", url.Values{"repoint_server_id": {"1"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("retry: %d", r.Code)
	}
	wantWrites(t, c.dns, "retry", "create A app.example.com 203.0.113.20")
	got = c.host(t, h.ID)
	if got.DNSRecordID == "" || got.DNSRecordProblem != "" {
		t.Fatalf("after retry: records %q problem %q", got.DNSRecordID, got.DNSRecordProblem)
	}

	// A save landing while the retarget runs wins.
	c.dns.onCreate = c.simulateSave(t, h.ID, "saved-by-user")
	if r := c.settingsDNS(t, "admin", url.Values{"server_ip_1": {"203.0.113.30"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("settings: %d", r.Code)
	}
	calls := writes(c.dns.take())
	if len(calls) != 3 || calls[0] != "delete "+got.DNSRecordID || calls[1] != "create A app.example.com 203.0.113.30" || !strings.HasPrefix(calls[2], "delete r") {
		t.Fatalf("provider writes = %q", calls)
	}
	if after := c.host(t, h.ID); after.DNSRecordID != "saved-by-user" {
		t.Fatalf("the retarget overwrote the save: %q", after.DNSRecordID)
	}

	// An Advanced route whose create fails keeps its provider and zone.
	c.dns.recs = nil
	dnsForm := url.Values{"dns_provider": {c.dns.id}, "dns_profile_id": {c.profile}, "dns_zone_id": {fakeZoneID}, "dns_zone_name": {fakeZoneName}, "dns_create_record": {"on"},
		"label": {"r"}, "enabled": {"on"}, "json_data": {`{"match":[{"host":["raw.example.com"]}],"handle":[{"handler":"static_response","body":"x"}]}`}}
	if r := c.do(t, "admin", http.MethodPost, "/raw-routes", dnsForm); r.Code != http.StatusSeeOther {
		t.Fatalf("raw create: %d %s", r.Code, refusal(r))
	}
	c.dns.take()
	c.dns.createErrFor = map[string]bool{"raw.example.com": true}
	if r := c.settingsDNS(t, "admin", url.Values{"server_ip_1": {"203.0.113.40"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("settings: %d", r.Code)
	}
	var prov, zone, ids string
	if err := c.db.QueryRow(`SELECT dns_provider, dns_zone_id, dns_record_id FROM raw_routes`).Scan(&prov, &zone, &ids); err != nil {
		t.Fatal(err)
	}
	if prov != c.dns.id || zone != fakeZoneID || ids != "" {
		t.Fatalf("raw route after a failed retarget: provider %q zone %q records %q", prov, zone, ids)
	}

	// The route gets its record back on its next save, and a save landing
	// while the next retarget runs wins over the job there too.
	c.dns.createErrFor = nil
	var rawID int64
	_ = c.db.QueryRow(`SELECT id FROM raw_routes`).Scan(&rawID)
	if r := c.do(t, "admin", http.MethodPost, "/raw-routes/"+strconv.FormatInt(rawID, 10), dnsForm); r.Code != http.StatusSeeOther {
		t.Fatalf("raw save: %d %s", r.Code, refusal(r))
	}
	if _, err := c.db.Exec(`DELETE FROM proxy_hosts`); err != nil { // only the route retargets below
		t.Fatal(err)
	}
	c.dns.take()
	c.dns.onCreate = func() {
		if _, err := c.db.Exec(`UPDATE raw_routes SET dns_record_id = 'saved-by-user' WHERE id = ?`, rawID); err != nil {
			t.Error(err)
		}
	}
	if r := c.settingsDNS(t, "admin", url.Values{"server_ip_1": {"203.0.113.50"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("settings: %d", r.Code)
	}
	calls = writes(c.dns.take())
	if len(calls) != 3 || calls[1] != "create A raw.example.com 203.0.113.50" || !strings.HasPrefix(calls[2], "delete r") {
		t.Fatalf("raw retarget writes = %q", calls)
	}
	_ = c.db.QueryRow(`SELECT dns_record_id FROM raw_routes WHERE id = ?`, rawID).Scan(&ids)
	if ids != "saved-by-user" {
		t.Fatalf("the retarget overwrote the route's save: %q", ids)
	}
}

// Item 5: with a zone allow-list, a request can't pair an allowed zone name
// with another zone's ID — not to read records (check-record) and not to
// save a host.
func TestCNAMEZoneIDMustMatchTheAllowedName(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	body, _ := json.Marshal([]dnsCredentialProfile{{ID: c.profile, Name: "Fake", ProviderID: c.dns.id,
		Credentials: map[string]string{"fake_token": t.Name() + "/" + c.dns.id}, ZoneAllowlist: []string{"example.com"}}})
	if err := models.SetSetting(c.db, settingDNSProfilesJSON, string(body)); err != nil {
		t.Fatal(err)
	}
	c.dns.seed("app.example.com", "TXT", "secret-in-the-excluded-zone")
	check := func(zoneID, zoneName string) map[string]any {
		r := c.do(t, "alice", http.MethodGet, "/api/dns-zones/check-record?provider="+c.dns.id+"&profile="+c.profile+"&zone="+zoneID+"&zone_name="+zoneName+"&fqdn=app.example.com&type=CNAME", nil)
		var out map[string]any
		_ = json.Unmarshal(r.Body.Bytes(), &out)
		return out
	}
	c.dns.findZones = nil
	if out := check(fakeOtherZoneID, "example.com"); out["ok"] != false {
		t.Fatalf("an allowed name with an excluded zone's ID was looked up: %v", out)
	}
	if len(c.dns.findZones) != 0 {
		t.Fatalf("the excluded zone was read: %v", c.dns.findZones)
	}
	if out := check(fakeZoneID, "example.com"); out["ok"] != true || out["exists"] != true {
		t.Fatalf("the allowed pair: %v", out)
	}
	if len(c.dns.findZones) != 1 || c.dns.findZones[0] != fakeZoneID {
		t.Fatalf("lookup zones = %v", c.dns.findZones)
	}
	// The same pair is refused on save, before anything is written.
	form := c.hostForm("app.example.com", nil)
	form.Set("dns_zone_id", fakeOtherZoneID)
	if h, rec := c.create(t, "admin", form); h != nil || !strings.Contains(refusal(rec), "does not match the provider's zones") {
		t.Fatalf("save with a mismatched zone pair: %q", refusal(rec))
	}
	wantWrites(t, c.dns, "refused save")
}
