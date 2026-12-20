// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Upstream SSRF guard (GHSA-r4wm-rgc5-q834, 3rd finding).
//
// A proxy host's ForwardHost/ForwardPort, its extra upstreams, and its upstream
// Host-header override all flow verbatim into Caddy's reverse_proxy `dial`
// (see caddy.BuildProxyRoute / client.go). Before v2.52.2 nothing constrained
// those values, so any account that can write a proxy host — including a
// low-privilege non-admin `user` account (per-row ownership, added in v2.52.1)
// — could point an upstream at the Caddy admin API (http://localhost:2019),
// the CaddyUI host's own loopback services, or cloud metadata
// (169.254.169.254) and read/alter internal state through the proxy. Combined
// with the user-settable upstream Host-header override, the admin API's origin
// check is defeated too, which is RCE-grade (POST /load rewrites Caddy).
//
// The guard is role-aware on purpose: proxying to loopback/LAN addresses is the
// primary, legitimate use of a reverse-proxy manager, so ADMINS are never
// restricted. Only NON-admin accounts are blocked from targeting loopback,
// unspecified, and link-local addresses (the SSRF-to-host / metadata vectors)
// and the configured Caddy admin endpoint. Private LAN ranges stay allowed so
// delegated users can still front their own internal apps.
//
// This is config-time validation. Caddy dials by the configured host on every
// request, so on its own it cannot stop DNS rebinding (a name that resolves to
// a public IP at save time and to loopback at dial time). Stock Caddy has no
// per-dial IP policy, so CaddyUI ships its own transport module for that
// (T-0976): caddymodules/guardedtransport, `caddyui_guarded`, built into the
// applegater/caddyui-caddy image. When the target Caddy has it, the sync
// emits it for every reverse_proxy in a non-admin-owned route
// (guarded_transport.go), and it closes any connection whose ACTUAL peer
// address is loopback, unspecified, link-local / metadata, or a Caddy admin
// endpoint address, before a request byte is written. On a stock Caddy this
// save-time check is the only one, and the Caddy servers page says so
// ("stock Caddy: DNS rebinding not guarded"). Keep the two deny sets in step:
// ipBlockedForNonAdmin + extraBlockedIPs here, builtinDeny in the module; both
// also refuse an IPv6 address carrying a refused IPv4 one (embeddedIPv4s here,
// EmbeddedIPv4s in the module: NAT64 incl. local-use, SIIT, 6to4,
// IPv4-compatible).

// ipBlockedForNonAdmin reports whether a resolved IP is one a non-admin account
// must not be able to reach as a proxy upstream.
func ipBlockedForNonAdmin(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || // 127.0.0.0/8, ::1
		ip.IsUnspecified() || // 0.0.0.0, ::
		ip.IsLinkLocalUnicast() || // 169.254.0.0/16 (incl. cloud metadata), fe80::/10
		ip.IsLinkLocalMulticast() {
		return true
	}
	// T-1021 item 2: all of 0.0.0.0/8 ("this network"), as the dial-time
	// module denies it: Linux connects 0.x.y.z to the local host.
	if v4 := ip.To4(); v4 != nil && v4[0] == 0 {
		return true
	}
	// T-0976: an IPv6 form that carries a blocked IPv4 address (NAT64,
	// 6to4, IPv4-compatible) is blocked too, as in the dial-time module.
	for _, v4 := range embeddedIPv4s(ip) {
		if ipBlockedForNonAdmin(v4) || extraBlockedIP(v4) {
			return true
		}
	}
	return false
}

var (
	nat64Prefix      = netip.MustParsePrefix("64:ff9b::/96")    // RFC 6052 well-known prefix
	nat64LocalPrefix = netip.MustParsePrefix("64:ff9b:1::/48")  // RFC 8215 local-use NAT64
	siitPrefix       = netip.MustParsePrefix("::ffff:0:0:0/96") // RFC 2765/6145 SIIT IPv4-translated
	sixToFourPfx     = netip.MustParsePrefix("2002::/16")       // RFC 3056
	v4CompatPrefix   = netip.MustParsePrefix("::/96")           // RFC 4291 IPv4-compatible (deprecated)
)

// rfc6052Layouts: the IPv4 byte positions for RFC 6052 prefix lengths /48,
// /56, /64 and /96 (byte 8 skipped); all fit in 64:ff9b:1::/48.
var rfc6052Layouts = [][4]int{{6, 7, 9, 10}, {7, 9, 10, 11}, {9, 10, 11, 12}, {12, 13, 14, 15}}

// embeddedIPv4s returns the IPv4 addresses an IPv6 address may carry: NAT64
// 64:ff9b::/96, local-use NAT64 64:ff9b:1::/48 (every RFC 6052 layout), SIIT
// ::ffff:0:0/96, 6to4 2002::/16 and IPv4-compatible ::/96. A host with such a
// path can reach that IPv4 address through it. Kept in step with
// EmbeddedIPv4s in caddymodules/guardedtransport. Teredo and ISATAP are out
// of scope (see there).
func embeddedIPv4s(ip net.IP) []net.IP {
	if ip == nil || ip.To4() != nil { // IPv4 and IPv4-mapped: nothing embedded
		return nil
	}
	a, ok := netip.AddrFromSlice(ip)
	if !ok || !a.Is6() {
		return nil
	}
	b := a.As16()
	at := func(l [4]int) net.IP { return net.IPv4(b[l[0]], b[l[1]], b[l[2]], b[l[3]]) }
	switch {
	case nat64LocalPrefix.Contains(a):
		out := make([]net.IP, 0, len(rfc6052Layouts))
		for i, l := range rfc6052Layouts {
			// A shorter layout read from an address written in another
			// one lands in 0.0.0.0/8 (the bytes before a /96 IPv4 are
			// zero), which a NAT64 gateway cannot translate to; those are
			// left out so ordinary local-use NAT64 upstreams still work.
			// The /96 layout is always kept.
			if v := at(l); i == len(rfc6052Layouts)-1 || v.To4()[0] != 0 {
				out = append(out, v)
			}
		}
		return out
	case nat64Prefix.Contains(a), siitPrefix.Contains(a), v4CompatPrefix.Contains(a):
		return []net.IP{at([4]int{12, 13, 14, 15})}
	case sixToFourPfx.Contains(a):
		return []net.IP{at([4]int{2, 3, 4, 5})}
	}
	return nil
}

// hostFromUpstream extracts the host portion from an upstream value that may be
// a bare host, a "host:port" dial string, or a bracketed IPv6 literal.
func hostFromUpstream(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return h
}

// upstreamHostBlockedForNonAdmin classifies a single upstream host string.
// adminHost, when non-empty, is the configured Caddy admin endpoint host and is
// blocked outright (covers a remote admin endpoint that isn't loopback). The
// full check of a non-admin's addresses is tenantGuard.dialProblem.
func upstreamHostBlockedForNonAdmin(host, adminHost string) bool {
	g := (&Server{}).newTenantGuard(false)
	d := &adminDeny{names: map[string]bool{}, ips: map[string]bool{}, ipPorts: map[string]map[uint16]bool{}}
	if h := normalizeGuardHost(adminHost); h != "" {
		d.names[h] = true
		if ip := parseGuardIP(h); ip != nil {
			d.ips[ip.String()] = true
		}
	}
	g.denyOnce.Do(func() { g.deny = d })
	return g.addressProblem(hostFromUpstream(host), "", false) != ""
}

// normalizeGuardHost is a host name as the guard compares it: trimmed, lower
// case, without trailing dots.
func normalizeGuardHost(h string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(h)), ".")
}

// parseGuardIP parses an IP address, also one with an IPv6 zone
// ("fe80::1%eth0"), which net.ParseIP does not read.
func parseGuardIP(h string) net.IP {
	if ip := net.ParseIP(h); ip != nil {
		return ip
	}
	if i := strings.IndexByte(h, '%'); i > 0 {
		return net.ParseIP(h[:i])
	}
	return nil
}

// adminHostFromURL parses the host (no port) out of a Caddy admin URL. Returns
// "" for unix sockets or unparseable values.
func adminHostFromURL(adminURL string) string {
	adminURL = strings.TrimSpace(adminURL)
	if adminURL == "" || strings.HasPrefix(adminURL, "unix") || strings.Contains(adminURL, "unix") {
		return ""
	}
	u, err := url.Parse(adminURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// validateProxyUpstreamsForUser returns a non-empty error message when a
// non-admin account tries to point any upstream (primary, extra, or Host
// override) at a blocked internal address. Admins are unrestricted.
func (s *Server) validateProxyUpstreamsForUser(cu *models.User, p *models.ProxyHost) string {
	if cu != nil && cu.Role == models.RoleAdmin {
		// T-1061: a name Caddy's host matcher refuses (admin_host_names.go).
		if msg := adminDomainListProblem(p.DomainList()); msg != "" {
			return msg
		}
		return adminAdvancedConfigHostProblem(p.AdvancedConfig) // T-1137
	}
	// v2.78.2: client certificate CA files are files Caddy reads from the
	// server (tenant_client_auth_guard.go).
	if msg := tenantClientAuthCAProblem(p); msg != "" {
		return msg
	}
	// T-1088 round 2: the per-host rate limit's size, with its own message
	// (the route check below would refuse it as a zone).
	if msg := tenantPerHostRateLimitProblem(p); msg != "" {
		return msg
	}
	// T-1091: request and response buffering, with its own message too.
	if msg := tenantProxyBufferProblem(p); msg != "" {
		return msg
	}
	if msg := s.certificateRefusal(cu, p.CertificateID); msg != "" { // v2.57.1
		return msg
	}
	g := s.newSaveGuard(userID(cu))                      // one guard (and lookup memo) for the save
	if msg := s.tenantProbeViolationG(g, p); msg != "" { // v2.57.1
		return msg
	}
	candidates := make([]string, 0, 4)
	candidates = append(candidates, p.ForwardHost)
	candidates = append(candidates, p.ExtraUpstreamList()...)
	// The Host override may also be the request's own Host
	// (requestHostPlaceholders, T-1004 review).
	if p.UpstreamHostOverride != "" && !requestHostPlaceholders[strings.TrimSpace(p.UpstreamHostOverride)] {
		candidates = append(candidates, p.UpstreamHostOverride)
	}
	for _, c := range candidates {
		if strings.TrimSpace(c) == "" {
			continue
		}
		if why := g.dialProblem(c, false); why != "" {
			return fmt.Sprintf("Upstream %q is not allowed: %s. Ask an administrator if this upstream is legitimate.", strings.TrimSpace(c), why)
		}
	}
	if why := s.tenantOwnTextViolation(p.AdvancedConfig); why != "" {
		return "Not allowed for a non-admin account: " + why + ". Ask an administrator."
	}
	// v2.57.1: also inspect the route CaddyUI would generate for this host, so
	// fields that become upstreams or handlers indirectly — additional upstream
	// rules, forward-proxy and forward-auth URLs, custom headers, advanced
	// config — are held to the same rules.
	// (Built with the buffers as a non-admin's host is deployed: "Buffer
	// full response" with no size is deployed with 1 MiB, not refused.)
	if msg := s.validateTenantRouteG(g, caddy.BuildProxyRoute(clampTenantProxyBuffers(*p), nil)); msg != "" {
		return msg
	}
	return ""
}

// validateTenantRoute is tenantRouteViolation phrased for a form error.
func (s *Server) validateTenantRoute(route any) string {
	return s.validateTenantRouteG(s.newSaveGuard(0), route)
}

// userID is cu's id, or 0.
func userID(cu *models.User) int64 {
	if cu == nil {
		return 0
	}
	return cu.ID
}

// validateTenantRouteG is validateTenantRoute within one save's guard.
func (s *Server) validateTenantRouteG(g *tenantGuard, route any) string {
	if why := s.tenantRouteViolationG(g, route); why != "" {
		return "Not allowed for a non-admin account: " + why + ". Ask an administrator."
	}
	return ""
}
