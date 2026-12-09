// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"
	"net/url"
	"testing"
)

// Issue #277: with a DNS provider/profile chosen but no zone (the zone list
// could not load), unticking "Create public DNS records" must survive the
// save on proxy hosts, redirections and Advanced routes, and no record is
// written.
func TestGH277SkipRecordKeptWithoutZone(t *testing.T) {
	type row struct {
		provider, profile, zone string
		skip                    bool
	}
	read := func(t *testing.T, c *cnameEnv, table, where string) row {
		t.Helper()
		var r row
		if err := c.db.QueryRow(`SELECT dns_provider, dns_profile_id, dns_zone_id, dns_skip_record FROM `+table+` WHERE `+where).
			Scan(&r.provider, &r.profile, &r.zone, &r.skip); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		return r
	}
	noZone := func(c *cnameEnv, base url.Values, tick bool) url.Values {
		v := url.Values{}
		for k, vals := range base {
			v[k] = vals
		}
		v.Set("dns_provider", c.dns.id)
		v.Set("dns_profile_id", c.profile)
		v.Del("dns_zone_id")
		v.Del("dns_zone_name")
		v.Del("dns_create_record")
		if tick {
			v.Set("dns_create_record", "on")
		}
		return v
	}

	for _, tick := range []bool{false, true} {
		name := "unticked"
		if tick {
			name = "ticked"
		}
		t.Run(name, func(t *testing.T) {
			c := newCNAMEEnv(t, fakeDNSCNAME)
			c.setServerIP(t, "203.0.113.10")

			// Proxy host: create, then edit again (the reporter's flow).
			ph := noZone(c, c.hostForm("p.example.com", nil), tick)
			if r := c.do(t, "admin", http.MethodPost, "/proxy-hosts", ph); r.Code != http.StatusSeeOther {
				t.Fatalf("proxy create: %d %s", r.Code, refusal(r))
			}
			got := read(t, c, "proxy_hosts", "domains = 'p.example.com'")
			if got.zone != "" || got.provider != c.dns.id || got.profile != c.profile || got.skip == tick {
				t.Fatalf("proxy host saved %+v (tick=%v)", got, tick)
			}
			var id string
			_ = c.db.QueryRow(`SELECT id FROM proxy_hosts WHERE domains = 'p.example.com'`).Scan(&id)
			if r := c.do(t, "admin", http.MethodPost, "/proxy-hosts/"+id, ph); r.Code != http.StatusSeeOther {
				t.Fatalf("proxy edit: %d %s", r.Code, refusal(r))
			}
			if got := read(t, c, "proxy_hosts", "domains = 'p.example.com'"); got.skip == tick {
				t.Fatalf("proxy host edit flipped the checkbox: %+v", got)
			}

			// Redirection host.
			rf := noZone(c, url.Values{"domains": {"r.example.com"}, "forward_scheme": {"https"},
				"forward_domain": {"new.example.org"}, "forward_http_code": {"301"}, "enabled": {"on"}}, tick)
			if r := c.do(t, "admin", http.MethodPost, "/redirection-hosts", rf); r.Code != http.StatusSeeOther {
				t.Fatalf("redirect create: %d %s", r.Code, refusal(r))
			}
			if got := read(t, c, "redirection_hosts", "domains = 'r.example.com'"); got.zone != "" || got.provider != c.dns.id || got.skip == tick {
				t.Fatalf("redirection saved %+v (tick=%v)", got, tick)
			}

			// Advanced route.
			raw := noZone(c, url.Values{"label": {"r"}, "enabled": {"on"},
				"json_data": {`{"match":[{"host":["raw.example.com"]}],"handle":[{"handler":"static_response","body":"x"}]}`}}, tick)
			if r := c.do(t, "admin", http.MethodPost, "/raw-routes", raw); r.Code != http.StatusSeeOther {
				t.Fatalf("raw create: %d %s", r.Code, refusal(r))
			}
			if got := read(t, c, "raw_routes", "label = 'r'"); got.zone != "" || got.provider != c.dns.id || got.skip == tick {
				t.Fatalf("raw route saved %+v (tick=%v)", got, tick)
			}

			// No zone, so nothing is written either way.
			wantWrites(t, c.dns, "no zone")
		})
	}
}

// With no provider and no profile the flag stays false whatever the box says
// (a hidden, unticked checkbox must not leave a stray skip flag behind).
func TestGH277NoDNSSelectionClearsSkip(t *testing.T) {
	c := newCNAMEEnv(t, fakeDNSCNAME)
	f := c.hostForm("n.example.com", nil)
	for _, k := range []string{"dns_provider", "dns_profile_id", "dns_zone_id", "dns_zone_name", "dns_create_record"} {
		f.Del(k)
	}
	if r := c.do(t, "admin", http.MethodPost, "/proxy-hosts", f); r.Code != http.StatusSeeOther {
		t.Fatalf("create: %d %s", r.Code, refusal(r))
	}
	var provider string
	var skip bool
	if err := c.db.QueryRow(`SELECT dns_provider, dns_skip_record FROM proxy_hosts WHERE domains = 'n.example.com'`).Scan(&provider, &skip); err != nil {
		t.Fatal(err)
	}
	if provider != "" || skip {
		t.Fatalf("provider=%q skip=%v", provider, skip)
	}
}
