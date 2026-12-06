// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Issue #179: managed CNAME records.

func TestValidateCNAMETarget(t *testing.T) {
	good := map[string]string{
		"home.example.com":                     "home.example.com",
		"Home.Example.COM.":                    "home.example.com",
		"  ddns.my-isp.net  ":                  "ddns.my-isp.net",
		"a.b.c.example.co.uk":                  "a.b.c.example.co.uk",
		"xn--bcher-kva.example":                "xn--bcher-kva.example",
		"1host.example.com":                    "1host.example.com",
		"h." + strings.Repeat("a", 63) + ".io": "h." + strings.Repeat("a", 63) + ".io",
	}
	for in, want := range good {
		got, err := ValidateCNAMETarget(in)
		if err != nil || got != want {
			t.Errorf("ValidateCNAMETarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", " ", ".", "localhost", "home", // not fully qualified
		"203.0.113.10", "2001:db8::1", "[2001:db8::1]", "::1", // IP literals
		"1.2.3.4.", "10.0.0", // numeric top-level label
		"*.example.com", "_acme.example.com", "home..example.com", "-home.example.com", "home-.example.com",
		"https://home.example.com", "home.example.com:443", "home.example.com/x", "home example.com",
		"bücher.example", "h." + strings.Repeat("a", 64) + ".io", strings.Repeat("a.", 127) + "io",
	}
	for _, in := range bad {
		if got, err := ValidateCNAMETarget(in); err == nil {
			t.Errorf("ValidateCNAMETarget(%q) = %q, want an error", in, got)
		}
	}
	if _, err := ValidateCNAMETarget("203.0.113.10"); err == nil || !strings.Contains(err.Error(), "IP address") {
		t.Errorf("an IP literal should say so, got %v", err)
	}
}

func TestProviderCNAMECapabilities(t *testing.T) {
	for _, d := range Descriptors() {
		if !d.CNAME || !SupportsCNAME(d.ID) {
			t.Errorf("%s: every built-in provider writes CNAME records", d.ID)
		}
		if want := d.ID == Cloudflare; SupportsApexCNAME(d.ID) != want {
			t.Errorf("%s: SupportsApexCNAME = %v, want %v (only Cloudflare flattens an apex CNAME)", d.ID, !want, want)
		}
	}
	if SupportsCNAME("nope") || SupportsApexCNAME("nope") {
		t.Error("an unknown provider must not claim CNAME support")
	}
	if !IsApex("Example.com.", "example.com") || IsApex("www.example.com", "example.com") || IsApex("example.com", "") {
		t.Error("IsApex is wrong")
	}
}

func TestRecordContentOnlyRewritesCNAME(t *testing.T) {
	cases := []struct {
		rtype, content string
		absolute       bool
		want           string
	}{
		{"A", "203.0.113.10", true, "203.0.113.10"},
		{"A", "203.0.113.10", false, "203.0.113.10"},
		{"AAAA", "2001:db8::1", true, "2001:db8::1"},
		{"CNAME", "Home.Example.com", true, "home.example.com."},
		{"cname", "home.example.com.", true, "home.example.com."},
		{"CNAME", "home.example.com.", false, "home.example.com"},
		{"CNAME", "home.example.com", false, "home.example.com"},
	}
	for _, c := range cases {
		if got := recordContent(c.rtype, c.content, c.absolute); got != c.want {
			t.Errorf("recordContent(%q, %q, %v) = %q, want %q", c.rtype, c.content, c.absolute, got, c.want)
		}
	}
	if !namecheapAddrEqual("home.example.com.", "HOME.example.com") || namecheapAddrEqual("a.example.com", "b.example.com") || !namecheapAddrEqual("203.0.113.1", "203.0.113.1") {
		t.Error("namecheapAddrEqual is wrong")
	}
}

// captureTransport records the request body and answers with a canned
// response, so provider adapters can be exercised without any network I/O.
type captureTransport struct {
	method, url string
	body        map[string]any
	reply       string
}

func (c *captureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.method, c.url = r.Method, r.URL.String()
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &c.body)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(c.reply)), Request: r}, nil
}

// DigitalOcean and Hetzner read a CNAME target relative to the zone unless it
// ends in a dot, so the adapter writes it absolute; an A record is unchanged.
func TestZoneFileProvidersWriteAbsoluteCNAMETargets(t *testing.T) {
	zone := Zone{ID: "example.com", Name: "example.com"}

	do := &captureTransport{reply: `{"domain_record":{"id":7,"type":"CNAME","name":"app","data":"home.example.com.","ttl":3600}}`}
	dop := &digitalOceanProvider{token: "x", httpClient: &http.Client{Transport: do}}
	rec, err := dop.CreateRecord(zone, "app.example.com", "Home.Example.com", "CNAME", 0)
	if err != nil || rec.ID != "7" {
		t.Fatalf("digitalocean create = %+v, %v", rec, err)
	}
	if do.body["type"] != "CNAME" || do.body["name"] != "app" || do.body["data"] != "home.example.com." {
		t.Errorf("digitalocean payload = %v", do.body)
	}
	if _, err := dop.CreateRecord(zone, "app.example.com", "203.0.113.10", "A", 0); err != nil || do.body["data"] != "203.0.113.10" {
		t.Errorf("digitalocean A payload = %v, %v", do.body, err)
	}

	hz := &captureTransport{reply: `{"record":{"id":"r1","type":"CNAME","name":"app","value":"home.example.com.","ttl":3600}}`}
	hzp := &hetznerProvider{token: "x", httpClient: &http.Client{Transport: hz}}
	if _, err := hzp.CreateRecord(Zone{ID: "zid", Name: "example.com"}, "app.example.com", "home.example.com", "CNAME", 0); err != nil {
		t.Fatal(err)
	}
	if hz.body["type"] != "CNAME" || hz.body["value"] != "home.example.com." || hz.body["name"] != "app" {
		t.Errorf("hetzner payload = %v", hz.body)
	}

	gd := &captureTransport{reply: `{}`}
	gdp := &godaddyProvider{apiKey: "k", apiSecret: "s", httpClient: &http.Client{Transport: gd}}
	rec, err = gdp.CreateRecord(zone, "app.example.com", "home.example.com.", "CNAME", 0)
	if err != nil || rec.ID != "CNAME|app" || rec.Content != "home.example.com" {
		t.Fatalf("godaddy create = %+v, %v", rec, err)
	}
}

// Gandi LiveDNS: a CNAME RRset is created with an absolute value and the
// usual composite ID, and FindRecord reports it under that same ID.
func TestGandiCNAMERecord(t *testing.T) {
	fake := &fakeLiveDNS{domains: []string{"example.com"}, rrsets: map[string][]gandiRRSet{}}
	p := newGandiTestProvider(t, fake)
	zone := Zone{ID: "example.com", Name: "example.com"}
	rec, err := p.CreateRecord(zone, "app.example.com", "home.example.com", "CNAME", 0)
	if err != nil || rec.ID != "app/CNAME" {
		t.Fatalf("create = %+v, %v", rec, err)
	}
	if sets := fake.rrsets["example.com"]; len(sets) != 1 || sets[0].Type != "CNAME" || sets[0].Values[0] != "home.example.com." {
		t.Fatalf("stored = %+v", sets)
	}
	found, err := p.FindRecord(zone, "app.example.com")
	if err != nil || len(found) != 1 || found[0].ID != rec.ID {
		t.Fatalf("find = %+v, %v", found, err)
	}
}
