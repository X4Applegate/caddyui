// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/dns"
)

// T-1238: Namecheap DNS-01 policies carry challenges.dns.ttl = 60s so Caddy's
// cleanup matches the TXT record Namecheap stored; every other provider's
// challenge JSON is exactly what it was before.
func TestNamecheapDNSChallengeTTL(t *testing.T) {
	for name, settings := range map[string]map[string]string{
		"unset": nil,
		"with propagation and resolvers": {
			settingACMEDNSResolvers:          "1.1.1.1",
			settingACMEDNSPropagationDelay:   "15s",
			settingACMEDNSPropagationTimeout: "5m",
		},
	} {
		s := propagationTestServer(t, settings)
		got := dnsChallengesBySubject(t, propagationTestPolicies(s))
		nc := got["nc.example.net"]
		if nc == nil {
			t.Fatalf("%s: no Namecheap policy", name)
		}
		if nc["ttl"] != "60s" {
			t.Errorf("%s: Namecheap ttl = %#v, want \"60s\"", name, nc["ttl"])
		}
		b, _ := json.Marshal(nc)
		if want := `"ttl":"60s"`; !strings.Contains(string(b), want) {
			t.Errorf("%s: Namecheap JSON lacks %s: %s", name, want, b)
		}
		for _, subj := range []string{"r53.example.com", "cf.example.org"} {
			ch := got[subj]
			if ch == nil {
				t.Fatalf("%s: no policy for %s", name, subj)
			}
			if _, ok := ch["ttl"]; ok {
				t.Errorf("%s: %s gained a ttl: %#v", name, subj, ch)
			}
			// Byte-identical to the challenge built without the T-1238 hook.
			before := map[string]any{}
			for k, v := range ch {
				before[k] = v
			}
			applyACMEDNSChallengeTTL(before, providerOfSubject(subj))
			a, _ := json.Marshal(ch)
			c, _ := json.Marshal(before)
			if string(a) != string(c) {
				t.Errorf("%s: %s JSON changed: %s vs %s", name, subj, a, c)
			}
		}
	}
}

func TestApplyACMEDNSChallengeTTLKeepsExisting(t *testing.T) {
	ch := map[string]any{"ttl": "2m"}
	applyACMEDNSChallengeTTL(ch, dns.Namecheap)
	if ch["ttl"] != "2m" {
		t.Errorf("existing ttl overwritten: %#v", ch)
	}
	for _, p := range []string{dns.Cloudflare, dns.Porkbun, dns.GoDaddy, dns.DigitalOcean, dns.Hetzner, dns.Route53, dns.Gandi, ""} {
		ch := map[string]any{}
		applyACMEDNSChallengeTTL(ch, p)
		if len(ch) != 0 {
			t.Errorf("provider %q got %#v", p, ch)
		}
	}
}

func providerOfSubject(subj string) string {
	switch subj {
	case "r53.example.com":
		return dns.Route53
	case "cf.example.org":
		return dns.Cloudflare
	}
	return dns.Namecheap
}

// The Namecheap docs section tells users how to clear TXT records left by
// earlier versions.
func TestNamecheapTXTCleanupDocsRender(t *testing.T) {
	e := newSecEnv(t)
	docs := e.do(t, "admin", http.MethodGet, "/docs", nil).Body.String()
	for _, want := range []string{`id="namecheap-acme-txt"`, "Leftover _acme-challenge TXT records", "60-second TTL", "Advanced DNS"} {
		if !strings.Contains(docs, want) {
			t.Errorf("docs page is missing %q", want)
		}
	}
	if strings.Contains(docs, "page.docs.dns01.namecheap_txt_cleanup") {
		t.Error("raw translation key leaked")
	}
}
