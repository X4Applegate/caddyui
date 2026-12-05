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

// localAddrParts reads a local_address the way Caddy v2.11 does when it
// loads the config, and reports whether Caddy accepts it (T-1046 review
// round 2). HTTPTransport.NewTransport parses it with
// caddy.ParseNetworkAddressWithDefaults(s, "tcp", 0), refuses a port range
// of more than one port and any network but tcp, tcp4 and tcp6, then binds
// net.ResolveTCPAddr(network, host:0). Each step is mirrored below. name is
// set when Caddy will look a host name up, with the IP network ("ip",
// "ip4" or "ip6") the answer must hold an address in.
//
// It is stricter than Caddy on purpose in three ways, none of which can
// stop a config from loading: a unix network is refused (Caddy loads it,
// but every TCP dial from it fails), so is any space or control character
// (Caddy trims spaces around the network only), and a host name must be
// plain LDH labels (Go's resolver also takes "_").
func localAddrParts(s string) (name LocalAddrName, ok bool) {
	if s == "" || hasControl(s) || strings.ContainsAny(s, " \t") {
		return LocalAddrName{}, false
	}
	// caddy.SplitNetworkAddress: the network is read case-insensitively
	// and defaults to tcp.
	nw := ""
	if before, after, cut := strings.Cut(s, "/"); cut {
		nw = strings.ToLower(strings.TrimSpace(before))
		s = after
	}
	var ipNet string
	switch nw {
	case "", "tcp":
		ipNet = "ip"
	case "tcp4":
		ipNet = "ip4"
	case "tcp6":
		ipNet = "ip6"
	default: // udp*: refused by Caddy; unix*: see above
		return LocalAddrName{}, false
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, _, err = net.SplitHostPort(net.JoinHostPort(strings.Trim(s, "[]"), "0"))
		port = ""
		if err != nil {
			return LocalAddrName{}, false
		}
	}
	// caddy.ParseNetworkAddressWithDefaults: at most 11 characters
	// (len("65535-65535")), each end of an optional range an unsigned
	// decimal 0-65535 (strconv.ParseUint: no sign); NewTransport then
	// refuses a range of more than one port.
	if port != "" {
		if len(port) > localAddrMaxPortLen {
			return LocalAddrName{}, false
		}
		before, after, found := strings.Cut(port, "-")
		if !found {
			after = before
		}
		start, err1 := strconv.ParseUint(before, 10, 16)
		end, err2 := strconv.ParseUint(after, 10, 16)
		if err1 != nil || err2 != nil || end != start {
			return LocalAddrName{}, false
		}
	}
	// net.ResolveTCPAddr: no host binds any address; an IP literal must be
	// of the network's family; anything else is looked up.
	if host == "" {
		return LocalAddrName{}, true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return LocalAddrName{}, localAddrIPInNet(ip, ipNet)
	}
	if !localHostRe.MatchString(host) {
		return LocalAddrName{}, false
	}
	return LocalAddrName{Host: host, IPNet: ipNet}, true
}

// localAddrMaxPortLen is Caddy's maxPortLen.
const localAddrMaxPortLen = len("65535-65535")

// localAddrIPInNet is the filter net.ResolveTCPAddr applies to an address
// for tcp4 (ipv4only, after its fallback from "::" to 0.0.0.0, Go issue
// 18806) and tcp6 (ipv6only: not an IPv4-mapped address).
func localAddrIPInNet(ip netip.Addr, ipNet string) bool {
	switch ipNet {
	case "ip4":
		return ip.Is4() || ip.Is4In6() || ip.WithZone("") == netip.IPv6Unspecified()
	case "ip6":
		return ip.Is6() && !ip.Is4In6()
	}
	return true
}

// LocalAddrOK reports whether Caddy accepts s as local_address, short of
// looking up a host name in it (LocalAddrLookupName). The save check
// (RouteValueProblems) also requires that the name resolves.
func LocalAddrOK(s string) bool {
	_, ok := localAddrParts(s)
	return ok
}

// LocalAddrName is a host name that Caddy looks up when it loads a
// local_address, with the IP network its answer must hold an address in:
// "ip" for tcp, "ip4" for tcp4/ and "ip6" for tcp6/ (T-1046 review round 2).
type LocalAddrName struct {
	Host  string
	IPNet string
}

// String is the name as a log line or note shows it.
func (n LocalAddrName) String() string {
	switch n.IPNet {
	case "ip4":
		return "tcp4/" + n.Host
	case "ip6":
		return "tcp6/" + n.Host
	}
	return n.Host
}

// lookupLocalAddrName is replaceable in tests.
var lookupLocalAddrName = func(n LocalAddrName) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := net.DefaultResolver.LookupNetIP(ctx, n.IPNet, n.Host)
	return err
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
		name, ok := localAddrParts(p.UpstreamLocalAddr)
		if ok && name.Host != "" && lookupLocalAddrName(name) != nil {
			ok = false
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

// LocalAddrLookupName returns the host name in local_address s that Caddy
// will look up when it loads the config, and false when there is none: s
// holds an IP literal or no host, or is not a value Caddy accepts (T-1018).
func LocalAddrLookupName(s string) (LocalAddrName, bool) {
	name, ok := localAddrParts(s)
	return name, ok && name.Host != ""
}

// ResolveLocalAddrName looks up a local-address host name the way the save
// check does (2 s timeout, on the CaddyUI host), for an address of the
// family Caddy needs (T-1018, T-1046).
func ResolveLocalAddrName(n LocalAddrName) error {
	return lookupLocalAddrName(n)
}
