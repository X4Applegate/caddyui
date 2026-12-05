// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1010: proxy-host settings Caddy checks when it loads the config. A value
// it refuses made Caddy refuse the WHOLE server config, so one host could
// block every sync on its server. The form refuses such values on save
// (RouteValueProblems); the route builder leaves them out for rows saved
// earlier, failing closed where the setting restricts access.

// clientIPEntryOK reports whether Caddy's client_ip matcher accepts e as one
// JSON range: an IP or a CIDR.
func clientIPEntryOK(e string) bool { return ClientIPEntryOK(e) }

// ClientIPEntryOK is clientIPEntryOK for other packages.
func ClientIPEntryOK(e string) bool {
	if strings.Contains(e, "/") {
		_, err := netip.ParsePrefix(e)
		return err == nil
	}
	_, err := netip.ParseAddr(e)
	return err == nil
}

// clientIPRanges splits an IP list the way the form documents it and returns
// the ranges Caddy accepts (private_ranges expanded) and whether any entry
// was left out.
func clientIPRanges(s string) (ranges []string, dropped bool) {
	for _, e := range parseCIDRList(s) {
		switch {
		case e == "private_ranges":
			ranges = append(ranges, caddyPrivateRanges...)
		case clientIPEntryOK(e):
			ranges = append(ranges, e)
		default:
			dropped = true
		}
	}
	return ranges, dropped
}

// caddyLBPolicies are the selection policies the image's Caddy has.
var caddyLBPolicies = map[string]bool{
	"random": true, "random_choose": true, "random_choice": true, "least_conn": true,
	"round_robin": true, "weighted_round_robin": true, "first": true, "ip_hash": true,
	"client_ip_hash": true, "uri_hash": true, "query": true, "header": true, "cookie": true,
}

// LBPolicyOK reports whether Caddy has the load-balancing policy s.
func LBPolicyOK(s string) bool { return caddyLBPolicies[s] }

var caddyHTTPVersions = map[string]bool{"1.1": true, "2": true, "h2c": true, "3": true}

var caddyTLSCurves = map[string]bool{
	"x25519mlkem768": true, "x25519": true, "secp256r1": true, "secp384r1": true, "secp521r1": true,
}

var caddyRenegotiation = map[string]bool{"never": true, "once": true, "freely": true}

// listEntries splits a comma-separated list, trimming blanks.
func listEntries(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// keepListed returns the entries of s that ok accepts.
func keepListed(s string, ok map[string]bool) []any {
	var out []any
	for _, v := range listEntries(s) {
		if ok[v] {
			out = append(out, v)
		}
	}
	return out
}

var localHostRe = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.?$`)

// localAddrParts splits a local address the way Caddy reads it
// ([network/]host[:port]) and reports whether its shape is one Caddy can
// load: network tcp/tcp4/tcp6, host an IP or a DNS name, port a number.
func localAddrParts(s string) (host string, ok bool) {
	if s == "" || hasControl(s) || strings.ContainsAny(s, " \t") {
		return "", false
	}
	if nw, rest, cut := strings.Cut(s, "/"); cut {
		switch nw {
		case "tcp", "tcp4", "tcp6":
		default:
			return "", false
		}
		s = rest
	}
	h, port := s, ""
	if hh, pp, err := net.SplitHostPort(s); err == nil {
		h, port = hh, pp
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		h = s[1 : len(s)-1]
	}
	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
			return "", false
		}
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", true
	}
	if h == "" || !localHostRe.MatchString(h) {
		return "", false
	}
	return h, true
}

// LocalAddrOK reports whether s has a shape Caddy accepts as local_address.
// A host name is looked up when Caddy loads the config; the save check
// (RouteValueProblems) also requires that it resolves.
func LocalAddrOK(s string) bool {
	_, ok := localAddrParts(s)
	return ok
}

// lookupHost is replaceable in tests.
var lookupHost = func(host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupHost(ctx, host)
}

// pemPathOK reports whether s is a plain absolute file path. Caddy reads the
// file when it loads the config, so a missing file still fails there; this
// only keeps out values that can never be a path.
func pemPathOK(s string) bool {
	return s != "" && filepath.IsAbs(s) && filepath.Clean(s) == s && !hasControl(s)
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// forwardProxyURLOK reports whether Caddy's url network proxy accepts s.
// Caddy itself only needs url.Parse to succeed; the scheme allow-list is
// stricter on purpose. A URL with {placeholders} is resolved per request,
// so only its parse is checked (tenant placeholders are guarded elsewhere).
func forwardProxyURLOK(s string) bool {
	if hasControl(s) || strings.ContainsAny(s, " \t") {
		return false
	}
	if strings.Contains(s, "{") && strings.Contains(s, "}") {
		_, err := url.Parse(s)
		return err == nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return false
	}
	if h := u.Hostname(); h == "" || strings.ContainsAny(h, " ()") {
		return false
	}
	if p := u.Port(); p != "" {
		if _, err := net.LookupPort("tcp", p); err != nil {
			return false
		}
	}
	return true
}

// healthProbeURI returns the active health check's probe URI, or "" when
// Caddy could not parse it (the check is then left out). Query parameters
// that would break an otherwise valid URI are dropped.
func healthProbeURI(p models.ProxyHost) string {
	uri := p.HealthCheckURI
	if uri == "" {
		return ""
	}
	if _, err := url.Parse(uri); err != nil {
		return ""
	}
	if q := strings.TrimPrefix(p.HealthCheckQueryParams, "?"); q != "" {
		sep := "?"
		if strings.Contains(uri, "?") {
			sep = "&"
		}
		if _, err := url.Parse(uri + sep + q); err == nil {
			return uri + sep + q
		}
	}
	return uri
}

// RouteValueProblem is one proxy-host value Caddy would refuse.
type RouteValueProblem struct {
	Field, Label, Value string
}

// RouteValueProblems lists the values in p that Caddy would refuse when it
// loads the route, for the form to show on save (T-1010). Each entry names
// the first bad item of its field.
func RouteValueProblems(p *models.ProxyHost) []RouteValueProblem {
	var out []RouteValueProblem
	add := func(field, label, value string) { out = append(out, RouteValueProblem{field, label, value}) }
	for _, f := range []struct{ field, label, raw string }{
		{"AccessList", "Access List", p.AccessList},
		{"IPBlocklist", "IP Blocklist", p.IPBlocklist},
		{"MaintenanceAllowedIPs", "Maintenance Allowed IPs", p.MaintenanceAllowedIPs},
	} {
		for _, e := range parseCIDRList(f.raw) {
			if e != "private_ranges" && !clientIPEntryOK(e) {
				add(f.field, f.label, e)
				break
			}
		}
	}
	if p.LBPolicy != "" && !LBPolicyOK(p.LBPolicy) {
		add("LBPolicy", "Load Balancing Policy", p.LBPolicy)
	}
	for _, f := range []struct {
		field, label, raw string
		ok                map[string]bool
	}{
		{"UpstreamHTTPVersions", "Upstream HTTP Versions", p.UpstreamHTTPVersions, caddyHTTPVersions},
		{"UpstreamTLSCurves", "Upstream TLS Curves", p.UpstreamTLSCurves, caddyTLSCurves},
	} {
		for _, v := range listEntries(f.raw) {
			if !f.ok[v] {
				add(f.field, f.label, v)
				break
			}
		}
	}
	if p.UpstreamTLSRenegotiation != "" && !caddyRenegotiation[p.UpstreamTLSRenegotiation] {
		add("UpstreamTLSRenegotiation", "Upstream TLS Renegotiation", p.UpstreamTLSRenegotiation)
	}
	if p.UpstreamLocalAddr != "" {
		host, ok := localAddrParts(p.UpstreamLocalAddr)
		if ok && host != "" {
			if _, err := lookupHost(host); err != nil {
				ok = false
			}
		}
		if !ok {
			add("UpstreamLocalAddr", "Upstream Local Address", p.UpstreamLocalAddr)
		}
	}
	for _, f := range []struct{ field, label, raw string }{
		{"UpstreamTLSCAPEMFile", "Upstream CA PEM File", p.UpstreamTLSCAPEMFile},
		{"UpstreamTLSClientCertFile", "Upstream Client Certificate File", p.UpstreamTLSClientCertFile},
		{"UpstreamTLSClientKeyFile", "Upstream Client Key File", p.UpstreamTLSClientKeyFile},
	} {
		if f.raw != "" && !pemPathOK(f.raw) {
			add(f.field, f.label, f.raw)
		}
	}
	if (p.UpstreamTLSClientCertFile == "") != (p.UpstreamTLSClientKeyFile == "") {
		add("UpstreamTLSClientKeyFile", "Upstream Client Certificate File and Key File (both are needed)", p.UpstreamTLSClientCertFile+p.UpstreamTLSClientKeyFile)
	}
	if p.ForwardProxyURL != "" && !forwardProxyURLOK(p.ForwardProxyURL) {
		add("ForwardProxyURL", "Forward Proxy URL", p.ForwardProxyURL)
	}
	if p.HealthCheckURI != "" && healthProbeURI(models.ProxyHost{HealthCheckURI: p.HealthCheckURI}) == "" {
		add("HealthCheckURI", "Health Check URI", p.HealthCheckURI)
	} else if p.HealthCheckURI != "" && strings.TrimPrefix(p.HealthCheckQueryParams, "?") != "" &&
		healthProbeURI(*p) == p.HealthCheckURI {
		add("HealthCheckQueryParams", "Health Check Query Params", p.HealthCheckQueryParams)
	}
	return out
}

// RedirectValueProblems is RouteValueProblems for a redirection host's IP
// lists.
func RedirectValueProblems(r *models.RedirectionHost) []RouteValueProblem {
	var out []RouteValueProblem
	for _, f := range []struct{ field, label, raw string }{
		{"AccessList", "Access List", r.AccessList},
		{"IPBlocklist", "IP Blocklist", r.IPBlocklist},
	} {
		for _, e := range parseCIDRList(f.raw) {
			if e != "private_ranges" && !clientIPEntryOK(e) {
				out = append(out, RouteValueProblem{f.field, f.label, e})
				break
			}
		}
	}
	return out
}

// JoinRouteValueProblems is one message line per problem.
func JoinRouteValueProblems(pr []RouteValueProblem) (labels, values string) {
	var l, v []string
	for _, p := range pr {
		l = append(l, p.Label)
		v = append(v, p.Value)
	}
	return strings.Join(l, ", "), strings.Join(v, `", "`)
}

// LocalAddrHostName returns the DNS name in an Upstream Local Address that
// Caddy will look up when it loads the config, or "" when the value holds an
// IP literal or is not a shape the route builder emits (T-1018).
func LocalAddrHostName(s string) string {
	host, ok := localAddrParts(s)
	if !ok {
		return ""
	}
	return host
}

// ResolveLocalAddrHost looks up a local-address host name the way the save
// check does (2 s timeout, on the CaddyUI host) (T-1018).
func ResolveLocalAddrHost(host string) error {
	_, err := lookupHost(host)
	return err
}
