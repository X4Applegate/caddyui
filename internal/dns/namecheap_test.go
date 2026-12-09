// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// Recorded-shape fixtures, modelled on the examples in Namecheap's API
// reference and the fixtures shipped with libdns/namecheap and
// namecheap/go-namecheap-sdk. No live Namecheap account is used.

const ncGetListPage1 = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
  <Errors />
  <Warnings />
  <RequestedCommand>namecheap.domains.getList</RequestedCommand>
  <CommandResponse Type="namecheap.domains.getList">
    <DomainGetListResult>
      <Domain ID="127" Name="example.com" User="owner" Created="02/15/2016" Expires="02/15/2027" IsExpired="false" IsLocked="false" AutoRenew="false" WhoisGuard="ENABLED" IsPremium="false" IsOurDNS="true"/>
      <Domain ID="381" Name="old-example.net" User="owner" Created="04/28/2016" Expires="04/28/2023" IsExpired="true" IsLocked="false" AutoRenew="true" WhoisGuard="NOTPRESENT" IsPremium="false" IsOurDNS="true"/>
    </DomainGetListResult>
    <Paging>
      <TotalItems>3</TotalItems>
      <CurrentPage>1</CurrentPage>
      <PageSize>2</PageSize>
    </Paging>
  </CommandResponse>
  <Server>WEB1-SANDBOX1</Server>
  <GMTTimeDifference>--5:00</GMTTimeDifference>
  <ExecutionTime>0.008</ExecutionTime>
</ApiResponse>`

const ncGetListPage2 = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
  <Errors />
  <CommandResponse Type="namecheap.domains.getList">
    <DomainGetListResult>
      <Domain ID="400" Name="example.co.uk" IsExpired="false" IsLocked="false"/>
    </DomainGetListResult>
    <Paging><TotalItems>3</TotalItems><CurrentPage>2</CurrentPage><PageSize>2</PageSize></Paging>
  </CommandResponse>
</ApiResponse>`

// ncGetHostsFixture: a mail zone (EmailType="MX") with MX, URL, URL301,
// FRAME, CAA with quotes, TXT with quotes and an MXE-free mix of the rest.
const ncGetHostsFixture = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
  <Errors />
  <Warnings />
  <RequestedCommand>namecheap.domains.dns.gethosts</RequestedCommand>
  <CommandResponse Type="namecheap.domains.dns.getHosts">
    <DomainDNSGetHostsResult Domain="example.com" EmailType="MX" IsUsingOurDNS="true">
      <host HostId="12" Name="@" Type="A" Address="203.0.113.10" MXPref="10" TTL="1800" AssociatedAppTitle="" FriendlyName="" IsActive="true" IsDDNSEnabled="false" />
      <host HostId="14" Name="www" Type="CNAME" Address="example.com." MXPref="10" TTL="300" AssociatedAppTitle="" FriendlyName="" IsActive="true" IsDDNSEnabled="false" />
      <host HostId="15" Name="@" Type="MX" Address="mx1.mail.example.net." MXPref="5" TTL="3600" AssociatedAppTitle="" FriendlyName="" IsActive="true" IsDDNSEnabled="false" />
      <host HostId="16" Name="@" Type="MX" Address="mx2.mail.example.net." MXPref="20" TTL="3600" AssociatedAppTitle="" FriendlyName="" IsActive="true" IsDDNSEnabled="false" />
      <host HostId="17" Name="@" Type="TXT" Address="v=spf1 include:_spf.example.net &quot;quoted&quot; ~all" MXPref="10" TTL="60" AssociatedAppTitle="" FriendlyName="" IsActive="true" IsDDNSEnabled="false" />
      <host HostId="18" Name="go" Type="URL" Address="http://www.example.org/landing?a=1&amp;b=2" MXPref="10" TTL="1800" AssociatedAppTitle="" FriendlyName="" IsActive="true" IsDDNSEnabled="false" />
      <host HostId="19" Name="perm" Type="URL301" Address="https://www.example.org/" MXPref="10" TTL="1800" AssociatedAppTitle="" FriendlyName="" IsActive="true" IsDDNSEnabled="false" />
      <host HostId="20" Name="framed" Type="FRAME" Address="https://www.example.org/framed" MXPref="10" TTL="1800" AssociatedAppTitle="" FriendlyName="" IsActive="true" IsDDNSEnabled="false" />
      <host HostId="21" Name="@" Type="CAA" Address="0 issue &quot;letsencrypt.org&quot;" MXPref="10" TTL="1800" AssociatedAppTitle="" FriendlyName="" IsActive="true" IsDDNSEnabled="false" />
      <host HostId="22" Name="v6" Type="AAAA" Address="2001:db8::1" MXPref="10" TTL="1799" AssociatedAppTitle="" FriendlyName="" IsActive="true" IsDDNSEnabled="false" />
    </DomainDNSGetHostsResult>
  </CommandResponse>
  <Server>PHX01SBAPIEXT05</Server>
  <ExecutionTime>0.011</ExecutionTime>
</ApiResponse>`

const ncGetHostsNotOurDNS = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
  <Errors />
  <CommandResponse Type="namecheap.domains.dns.getHosts">
    <DomainDNSGetHostsResult Domain="example.com" EmailType="NONE" IsUsingOurDNS="false" />
  </CommandResponse>
</ApiResponse>`

const ncSetHostsOK = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
  <Errors />
  <Warnings />
  <RequestedCommand>namecheap.domains.dns.setHosts</RequestedCommand>
  <CommandResponse Type="namecheap.domains.dns.setHosts">
    <DomainDNSSetHostsResult Domain="example.com" IsSuccess="true">
      <Warnings />
    </DomainDNSSetHostsResult>
  </CommandResponse>
  <Server>PHX01SBAPIEXT06</Server>
</ApiResponse>`

const ncSetHostsNotSuccess = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
  <Errors />
  <CommandResponse Type="namecheap.domains.dns.setHosts">
    <DomainDNSSetHostsResult Domain="example.com" IsSuccess="false" />
  </CommandResponse>
</ApiResponse>`

const ncErrorEnvelope = `<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="ERROR" xmlns="http://api.namecheap.com/xml.response">
  <Errors>
    <Error Number="1011150">Parameter RequestIP is invalid</Error>
  </Errors>
  <Warnings />
  <RequestedCommand />
  <Server>PHX01SBAPIEXT05</Server>
</ApiResponse>`

// fakeNamecheap serves fixtures per Command and records each request form.
type fakeNamecheap struct {
	mu        sync.Mutex
	responses map[string][]string // command → queued bodies (last one repeats)
	calls     []url.Values
	methods   []string
	rawQuery  []string
}

func (f *fakeNamecheap) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.methods = append(f.methods, r.Method)
		f.rawQuery = append(f.rawQuery, r.URL.RawQuery)
		_ = r.ParseForm()
		f.calls = append(f.calls, r.PostForm)
		cmd := r.PostForm.Get("Command")
		q := f.responses[cmd]
		if len(q) == 0 {
			_, _ = w.Write([]byte(ncErrorEnvelope))
			return
		}
		body := q[0]
		if len(q) > 1 {
			f.responses[cmd] = q[1:]
		}
		_, _ = w.Write([]byte(body))
	})
}

func newFakeNamecheap(t *testing.T, responses map[string][]string) (*fakeNamecheap, *namecheapProvider) {
	t.Helper()
	f := &fakeNamecheap{responses: responses}
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	p := Build(Namecheap, map[string]string{"nc_api_user": "u", "nc_api_key": "k-secret", "nc_client_ip": "203.0.113.42"}).(*namecheapProvider)
	p.endpoint = srv.URL
	p.httpClient = &http.Client{Timeout: 5 * time.Second}
	return f, p
}

func (f *fakeNamecheap) lastSetHosts(t *testing.T) url.Values {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.calls) - 1; i >= 0; i-- {
		if f.calls[i].Get("Command") == "namecheap.domains.dns.setHosts" {
			return f.calls[i]
		}
	}
	t.Fatal("no setHosts call")
	return nil
}

// TestNamecheapBodyStructIsValid pins the #277 root cause: encoding/xml must
// accept every tag on the response struct.
func TestNamecheapBodyStructIsValid(t *testing.T) {
	var r ncResponse
	if err := xml.Unmarshal([]byte(ncSetHostsOK), &r); err != nil {
		t.Fatalf("ncResponse struct rejected by encoding/xml: %v", err)
	}
}

func TestNamecheapListZonesPagesAndSkipsExpired(t *testing.T) {
	f, p := newFakeNamecheap(t, map[string][]string{
		"namecheap.domains.getList": {ncGetListPage1, ncGetListPage2},
	})
	zones, err := p.ListZones()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, z := range zones {
		names = append(names, z.Name)
	}
	if got := strings.Join(names, ","); got != "example.com,example.co.uk" {
		t.Fatalf("zones = %q", got)
	}
	if len(f.calls) != 2 || f.calls[1].Get("Page") != "2" {
		t.Fatalf("expected 2 paged calls, got %d", len(f.calls))
	}
	// POST, credentials only in the body, never in the URL.
	for i, m := range f.methods {
		if m != http.MethodPost {
			t.Errorf("call %d used %s, want POST", i, m)
		}
		if strings.Contains(f.rawQuery[i], "k-secret") || f.rawQuery[i] != "" {
			t.Errorf("call %d leaked params into the URL: %q", i, f.rawQuery[i])
		}
	}
	if f.calls[0].Get("ApiKey") != "k-secret" || f.calls[0].Get("ClientIp") != "203.0.113.42" {
		t.Error("auth fields missing from form body")
	}
	if msg, err := p.Ping(); err == nil && !strings.Contains(msg, "ok") {
		t.Errorf("Ping = %q", msg)
	}
}

func TestNamecheapErrorEnvelope(t *testing.T) {
	_, p := newFakeNamecheap(t, map[string][]string{})
	_, err := p.ListZones()
	if err == nil || !strings.Contains(err.Error(), "Parameter RequestIP is invalid (code 1011150)") {
		t.Fatalf("err = %v", err)
	}
}

// TestNamecheapCreateRecordRoundTripIsLossless: the full host list goes back
// exactly as getHosts reported it, plus the new row, and EmailType is left
// out so Namecheap keeps the zone's mail mode.
func TestNamecheapCreateRecordRoundTripIsLossless(t *testing.T) {
	f, p := newFakeNamecheap(t, map[string][]string{
		"namecheap.domains.dns.getHosts": {ncGetHostsFixture},
		"namecheap.domains.dns.setHosts": {ncSetHostsOK},
	})
	rec, err := p.CreateRecord(Zone{ID: "example.com", Name: "example.com"}, "app.example.com", "198.51.100.7", "A", 300)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ID != "A|app|198.51.100.7" {
		t.Errorf("record id = %q", rec.ID)
	}
	got := f.lastSetHosts(t)
	want := []struct{ name, typ, addr, ttl, pref string }{
		{"@", "A", "203.0.113.10", "1800", ""},
		{"www", "CNAME", "example.com.", "300", ""},
		{"@", "MX", "mx1.mail.example.net.", "3600", "5"},
		{"@", "MX", "mx2.mail.example.net.", "3600", "20"},
		{"@", "TXT", `v=spf1 include:_spf.example.net "quoted" ~all`, "60", ""},
		{"go", "URL", "http://www.example.org/landing?a=1&b=2", "1800", ""},
		{"perm", "URL301", "https://www.example.org/", "1800", ""},
		{"framed", "FRAME", "https://www.example.org/framed", "1800", ""},
		{"@", "CAA", `0 issue "letsencrypt.org"`, "1800", ""},
		{"v6", "AAAA", "2001:db8::1", "1799", ""},
		{"app", "A", "198.51.100.7", "300", ""},
	}
	for i, w := range want {
		idx := fmt.Sprint(i + 1)
		if got.Get("HostName"+idx) != w.name || got.Get("RecordType"+idx) != w.typ ||
			got.Get("Address"+idx) != w.addr || got.Get("TTL"+idx) != w.ttl || got.Get("MXPref"+idx) != w.pref {
			t.Errorf("row %s = %q %q %q ttl=%q pref=%q, want %+v", idx,
				got.Get("HostName"+idx), got.Get("RecordType"+idx), got.Get("Address"+idx),
				got.Get("TTL"+idx), got.Get("MXPref"+idx), w)
		}
	}
	if got.Get("HostName12") != "" {
		t.Error("extra row sent")
	}
	if _, ok := got["EmailType"]; ok {
		t.Error("EmailType must be omitted so Namecheap keeps the mail mode")
	}
	for k := range got {
		if strings.HasPrefix(k, "HostId") || strings.HasPrefix(k, "AssociatedAppTitle") {
			t.Errorf("read-only field %s sent", k)
		}
	}
	if got.Get("SLD") != "example" || got.Get("TLD") != "com" {
		t.Errorf("SLD/TLD = %q/%q", got.Get("SLD"), got.Get("TLD"))
	}
}

func TestNamecheapDeleteRecordKeepsTheRest(t *testing.T) {
	f, p := newFakeNamecheap(t, map[string][]string{
		"namecheap.domains.dns.getHosts": {ncGetHostsFixture},
		"namecheap.domains.dns.setHosts": {ncSetHostsOK},
	})
	if err := p.DeleteRecord(Zone{Name: "example.com"}, "CNAME|www|example.com"); err != nil {
		t.Fatal(err)
	}
	got := f.lastSetHosts(t)
	if got.Get("HostName10") != "" || got.Get("HostName9") != "v6" {
		t.Fatalf("expected 9 rows ending in v6, got %v", got)
	}
	for k, v := range got {
		if strings.HasPrefix(k, "HostName") && v[0] == "www" {
			t.Error("www not removed")
		}
	}
	if got.Get("MXPref2") != "5" || got.Get("Address5") != "http://www.example.org/landing?a=1&b=2" {
		t.Error("rows after the deleted one shifted wrongly")
	}
}

func TestNamecheapRefusesWhenNotUsingNamecheapDNS(t *testing.T) {
	f, p := newFakeNamecheap(t, map[string][]string{
		"namecheap.domains.dns.getHosts": {ncGetHostsNotOurDNS},
		"namecheap.domains.dns.setHosts": {ncSetHostsOK},
	})
	_, err := p.CreateRecord(Zone{Name: "example.com"}, "app.example.com", "198.51.100.7", "A", 300)
	if err == nil || !strings.Contains(err.Error(), "does not use Namecheap's nameservers") {
		t.Fatalf("err = %v", err)
	}
	for _, c := range f.calls {
		if c.Get("Command") == "namecheap.domains.dns.setHosts" {
			t.Fatal("setHosts must not be called for a zone off Namecheap DNS")
		}
	}
}

func TestNamecheapSetHostsFailures(t *testing.T) {
	for name, body := range map[string]string{
		"IsSuccess=false": ncSetHostsNotSuccess,
		"ERROR envelope":  ncErrorEnvelope,
	} {
		t.Run(name, func(t *testing.T) {
			_, p := newFakeNamecheap(t, map[string][]string{
				"namecheap.domains.dns.getHosts": {ncGetHostsFixture},
				"namecheap.domains.dns.setHosts": {body},
			})
			if _, err := p.CreateRecord(Zone{Name: "example.com"}, "app.example.com", "198.51.100.7", "A", 300); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestNamecheapFindRecord(t *testing.T) {
	_, p := newFakeNamecheap(t, map[string][]string{
		"namecheap.domains.dns.getHosts": {ncGetHostsFixture},
	})
	recs, err := p.FindRecord(Zone{Name: "example.com"}, "www.example.com")
	if err != nil || len(recs) != 1 || recs[0].ID != "CNAME|www|example.com." || recs[0].TTL != 300 {
		t.Fatalf("recs=%+v err=%v", recs, err)
	}
}
