// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// T-1239 (#277 items 2 and 3): the proxy host form and the guided Publish
// flow show what the DNS target field means for the chosen record type,
// point a DNS error at the field that caused it, and summarise the record
// on the review step. Same in-memory DNS provider as dns_cname_test.go.

func TestPublishFormDNSTargetFieldFollowsRecordType(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	c.setServerDefaults(t, "", "", false)

	page := c.do(t, "admin", http.MethodGet, "/proxy-hosts/new", url.Values{}).Body.String()
	for _, want := range []string{
		`CNAME target (host name)`,      // 2c: the label says what it is
		`id="dns-a-target"`,             // 2a: the read-only A target
		`data-server-ip="203.0.113.10"`, // ... showing the server's IP
		`>203.0.113.10</p>`,             // rendered, not only in JS
		`data-client-validate`,          // 2b: checked before the review step
		`data-msg-cname-ip="A CNAME target must be a host name, not an IP address.`,
		`id="dns-cname-target-error"`,  // the message sits under the field
		`data-error-field=""`,          // no error on a fresh form
		`id="publish-dns-review-i18n"`, // 3: the review strings
		`data-review-target="Points at"`,
		`data-review-create="Create public record"`,
		`<strong data-review-dns-target>`, // 3: the review rows
		`<strong data-review-dns-zone>`,
		`<strong data-review-dns-create>`,
		`<strong data-review-dns-names>`,
		`<strong data-review-dns-record>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("new proxy host form is missing %q", want)
		}
	}

	// A tenant on a server whose policy fixes the record type gets neither
	// the target input nor the A-target block: there is nothing to choose.
	tenant := c.do(t, "alice", http.MethodGet, "/proxy-hosts/new", url.Values{}).Body.String()
	if strings.Contains(tenant, `id="dns-cname-target"`) || strings.Contains(tenant, `id="dns-a-target"`) {
		t.Error("a tenant without a record type choice sees the target controls")
	}
	if !strings.Contains(tenant, `id="dns-record-type-fixed"`) {
		t.Error("a tenant no longer sees the fixed record type")
	}
}

func TestPublishCNAMETargetErrorPointsAtTheField(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	c.setServerDefaults(t, "", "", false)

	// 2b: a CNAME at an IP is refused by the server (the authority), and the
	// re-rendered guided form names the target field and shows the message
	// next to it, so the flow can reopen the DNS step.
	h, rec := c.create(t, "admin", c.hostForm("app.example.com", url.Values{
		"guided": {"1"}, "dns_record_type": {"CNAME"}, "dns_cname_target": {"192.0.2.7"},
	}))
	if h != nil {
		t.Fatal("a CNAME target that is an IP address was accepted")
	}
	wantWrites(t, c.dns, "refused CNAME at an IP")
	body := rec.Body.String()
	if !strings.Contains(refusal(rec), "is an IP address") {
		t.Fatalf("unexpected refusal: %s", refusal(rec))
	}
	for _, want := range []string{
		`data-error-field="dns_cname_target"`,
		`class="proxy-form--guided"`,
		`aria-invalid="true"`,
		`value="192.0.2.7"`, // what was typed is kept
	} {
		if !strings.Contains(body, want) {
			t.Errorf("error page is missing %q", want)
		}
	}
	i := strings.Index(body, `id="dns-cname-target-error"`)
	if i < 0 {
		t.Fatal("no inline error under the target field")
	}
	inline := body[i : i+strings.Index(body[i:], "</p>")]
	if strings.Contains(inline, "hidden") || !strings.Contains(inline, "is an IP address") {
		t.Errorf("inline error not shown next to the field: %s", inline)
	}

	// An unknown record type points at the type select instead.
	_, rec = c.create(t, "admin", c.hostForm("bad.example.com", url.Values{"guided": {"1"}, "dns_record_type": {"MX"}}))
	body = rec.Body.String()
	if !strings.Contains(body, `data-error-field="dns_record_type"`) || !strings.Contains(body, `id="dns-record-error"`) {
		t.Error("unknown record type error does not point at the record type field")
	}

	// An error that is not about DNS names no field: the flow keeps its
	// usual behaviour.
	if h, rec := c.create(t, "admin", c.hostForm("dup.example.com", nil)); h == nil {
		t.Fatalf("create: %s", refusal(rec))
	}
	_, rec = c.create(t, "admin", c.hostForm("dup.example.com", url.Values{"guided": {"1"}}))
	body = rec.Body.String()
	if !strings.Contains(body, "already in use") || !strings.Contains(body, `data-error-field=""`) {
		t.Errorf("a domain conflict was attributed to a DNS field: %s", refusal(rec))
	}
	if strings.Contains(body, `id="dns-record-error"`) {
		t.Error("the record type error line rendered for a non-DNS error")
	}
}

func TestPublishCNAMEWithoutTargetPointsAtTheField(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	c.setServerDefaults(t, "", "", false) // no server CNAME target
	_, rec := c.create(t, "admin", c.hostForm("app.example.com", url.Values{"guided": {"1"}, "dns_record_type": {"CNAME"}}))
	if !strings.Contains(rec.Body.String(), `data-error-field="dns_cname_target"`) {
		t.Fatalf("a CNAME with no target is not attributed to the target field: %s", refusal(rec))
	}
}

func TestDNSPrefsErrorField(t *testing.T) {
	if got := dnsPrefsErrorField("Unknown DNS record type. Choose the server default, A or CNAME."); got != formFieldDNSType {
		t.Errorf("unknown type -> %q", got)
	}
	if got := dnsPrefsErrorField("Invalid CNAME target: x."); got != formFieldDNSTarget {
		t.Errorf("bad target -> %q", got)
	}
}

// Redirections and Advanced routes share the record controls partial, so
// they get the same label, read-only A target and client check.
func TestRedirectAndRawFormsShareDNSTargetBehaviour(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	c.setServerIP(t, "203.0.113.10")
	for _, path := range []string{"/redirection-hosts/new", "/raw-routes/new"} {
		rec := c.do(t, "admin", http.MethodGet, path, url.Values{})
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: HTTP %d", path, rec.Code)
		}
		page := rec.Body.String()
		for _, want := range []string{`CNAME target (host name)`, `id="dns-a-target"`, `data-client-validate`, `window.caddyuiDNSTarget`, `data-server-ip="203.0.113.10"`} {
			if !strings.Contains(page, want) {
				t.Errorf("%s is missing %q", path, want)
			}
		}
	}
}
