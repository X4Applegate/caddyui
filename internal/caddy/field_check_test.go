// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1010: an Access List with entries Caddy cannot parse must never widen
// access: bad entries are left out, and a list with no usable entry denies
// everyone instead of dropping the gate.
func TestAccessListFailsClosed(t *testing.T) {
	cases := []struct {
		raw         string
		wantRanges  []string
		wantDenyAll bool
		wantNoGate  bool
	}{
		{raw: "10.0.0.0/8, bad(", wantRanges: []string{"10.0.0.0/8"}},
		{raw: "bad(", wantDenyAll: true},
		{raw: "x y {", wantDenyAll: true},
		{raw: " , ", wantNoGate: true},
		{raw: "private_ranges", wantRanges: caddyPrivateRanges},
	}
	for _, c := range cases {
		hs := accessListHandler(c.raw)
		b, _ := json.Marshal(hs)
		js := string(b)
		switch {
		case c.wantNoGate:
			if len(hs) != 0 {
				t.Errorf("%q: want no gate, got %s", c.raw, js)
			}
		case c.wantDenyAll:
			if len(hs) != 1 || strings.Contains(js, "match") || !strings.Contains(js, "403") {
				t.Errorf("%q: want an unconditional 403, got %s", c.raw, js)
			}
		default:
			if len(hs) != 1 || strings.Contains(js, "bad(") {
				t.Errorf("%q: got %s", c.raw, js)
			}
			for _, r := range c.wantRanges {
				if !strings.Contains(js, `"`+r+`"`) {
					t.Errorf("%q: range %s missing from %s", c.raw, r, js)
				}
			}
		}
	}
	// Through the host and redirect builders.
	for _, raw := range []string{"bad(", "a b"} {
		p := models.ProxyHost{ID: 1, Domains: "a.test", ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 80, Enabled: true, AccessList: raw}
		b, _ := json.Marshal(BuildProxyRoute(p, nil))
		if !strings.Contains(string(b), `{"handler":"subroute","routes":[{"handle":[{"body":"403 Forbidden\n","handler":"static_response"`) {
			t.Errorf("proxy host AccessList=%q: no deny-all gate in %s", raw, b)
		}
		r := models.RedirectionHost{ID: 1, Domains: "a.test", ForwardDomain: "b.test", Enabled: true, AccessList: raw}
		b, _ = json.Marshal(BuildRedirectRoute(r))
		if !strings.Contains(string(b), `{"handler":"subroute","routes":[{"handle":[{"body":"403 Forbidden\n","handler":"static_response"`) {
			t.Errorf("redirect AccessList=%q: no deny-all gate in %s", raw, b)
		}
	}
}

// Maintenance bypass entries Caddy cannot parse are left out: with none
// left, maintenance applies to everyone.
func TestMaintenanceAllowedIPsBadEntriesDoNotBypass(t *testing.T) {
	p := models.ProxyHost{ID: 1, Domains: "a.test", ForwardScheme: "http", ForwardHost: "127.0.0.1", ForwardPort: 80, Enabled: true,
		MaintenanceMode: true, MaintenanceAllowedIPs: "bad("}
	b, _ := json.Marshal(BuildProxyRoute(p, nil))
	if strings.Contains(string(b), "bad(") || strings.Contains(string(b), "client_ip") {
		t.Fatalf("bad bypass entry reached the route: %s", b)
	}
	if strings.Contains(string(b), `"reverse_proxy"`) && !strings.Contains(string(b), "static_response") {
		t.Fatalf("maintenance page missing: %s", b)
	}
}

func TestRouteValueProblems(t *testing.T) {
	orig := lookupHost
	lookupHost = func(h string) ([]string, error) {
		if h == "localhost" {
			return []string{"127.0.0.1"}, nil
		}
		return nil, errors.New("no such host")
	}
	defer func() { lookupHost = orig }()
	bad := []models.ProxyHost{
		{AccessList: "10.0.0.0/8 bad("}, {IPBlocklist: "x"}, {MaintenanceAllowedIPs: "1.2.3.4/99"},
		{LBPolicy: "bad("}, {UpstreamHTTPVersions: "1.1,9"}, {UpstreamTLSCurves: "x25519, p999"},
		{UpstreamTLSRenegotiation: "sometimes"}, {UpstreamLocalAddr: "unix//x"}, {UpstreamLocalAddr: "bad( host"}, {UpstreamLocalAddr: "no-such-host.invalid"},
		{UpstreamTLSCAPEMFile: "relative.pem"}, {UpstreamTLSClientCertFile: "/a.pem"},
		{UpstreamTLSClientCertFile: "/a.pem", UpstreamTLSClientKeyFile: "../k.pem"},
		{ForwardProxyURL: "ftp://x"}, {ForwardProxyURL: "http://{env.H}:3128"}, {ForwardProxyURL: "a\nb"}, {HealthCheckURI: "/h\x01"},
		{HealthCheckURI: "/h", HealthCheckQueryParams: "a\nb"},
	}
	for _, p := range bad {
		if len(RouteValueProblems(&p)) == 0 {
			t.Errorf("not refused: %+v", p)
		}
	}
	good := []models.ProxyHost{
		{AccessList: "10.0.0.0/8, ::1\n192.0.2.1 private_ranges"}, {LBPolicy: "random_choice"},
		{UpstreamHTTPVersions: "1.1, 2"}, {UpstreamTLSCurves: "x25519,secp256r1"},
		{UpstreamTLSRenegotiation: "once"}, {UpstreamLocalAddr: "192.0.2.1"},
		{UpstreamTLSCAPEMFile: "/etc/ssl/ca.pem"},
		{UpstreamTLSClientCertFile: "/c.pem", UpstreamTLSClientKeyFile: "/k.pem"},
		{ForwardProxyURL: "http://proxy.test:3128"}, {ForwardProxyURL: "{env.HTTP_PROXY}"},
		{UpstreamLocalAddr: "tcp4/192.0.2.1"}, {UpstreamLocalAddr: "[::1]:0"}, {UpstreamLocalAddr: "localhost"},
		{HealthCheckURI: "/h?x=1", HealthCheckQueryParams: "&a=1"}, {HealthCheckURI: "/h", HealthCheckQueryParams: "?a=1"},
	}
	for _, p := range good {
		if pr := RouteValueProblems(&p); len(pr) != 0 {
			t.Errorf("refused %+v: %+v", p, pr)
		}
	}
}

func TestRandomChoiceMapsToCaddyModule(t *testing.T) {
	if caddyLBPolicy("random_choice") != "random_choose" || !LBPolicyOK("random_choice") {
		t.Fatal("random_choice must stay accepted and map to random_choose")
	}
}
