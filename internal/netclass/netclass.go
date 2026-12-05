// SPDX-License-Identifier: Apache-2.0

// Package netclass classifies a client IP address as LAN or WAN for the
// analytics LAN / WAN filter (issue #213).
package netclass

import (
	"net/netip"
	"strings"
)

// cgnat is the shared address space used by carrier-grade NAT and by
// overlay VPNs such as Tailscale (RFC 6598). netip has no helper for it.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// IsLAN reports whether raw is a private or local client address:
//
//   - RFC 1918 private IPv4 (10/8, 172.16/12, 192.168/16)
//   - IPv6 unique local addresses (fc00::/7)
//   - CGNAT shared space 100.64.0.0/10
//   - loopback (127/8, ::1)
//   - link-local (169.254/16, fe80::/10)
//   - the IPv4-mapped IPv6 form (::ffff:a.b.c.d) of any of the above
//
// Anything else — including an empty or unparseable value — is WAN. An
// unknown client is never hidden by the "WAN only" view, which is the safer
// default for a filter whose purpose is to hide the operator's own traffic.
//
// A host:port or bracketed IPv6 literal is accepted, because some log
// pipelines hand the remote address over with its port attached.
func IsLAN(raw string) bool {
	addr, ok := parse(raw)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	switch {
	case addr.IsPrivate(), addr.IsLoopback(), addr.IsLinkLocalUnicast():
		return true
	case addr.Is4() && cgnat.Contains(addr):
		return true
	}
	return false
}

func parse(raw string) (netip.Addr, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.WithZone(""), true
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return ap.Addr().WithZone(""), true
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		if addr, err := netip.ParseAddr(raw[1 : len(raw)-1]); err == nil {
			return addr.WithZone(""), true
		}
	}
	return netip.Addr{}, false
}

// Filter is the LAN / WAN / All choice. The zero value is All.
type Filter int

const (
	All Filter = iota
	LAN
	WAN
)

// ParseFilter maps a query-string value to a Filter. Unknown values mean All
// so a stale bookmark never hides data silently.
func ParseFilter(raw string) Filter {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "lan":
		return LAN
	case "wan":
		return WAN
	}
	return All
}

// String is the query-string form ("" for All).
func (f Filter) String() string {
	switch f {
	case LAN:
		return "lan"
	case WAN:
		return "wan"
	}
	return ""
}
