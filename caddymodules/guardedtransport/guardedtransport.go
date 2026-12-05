// SPDX-License-Identifier: Apache-2.0

// Package guardedtransport is a Caddy reverse_proxy transport,
// `http.reverse_proxy.transport.caddyui_guarded`, that CaddyUI emits for
// reverse_proxy routes owned by NON-admin accounts (T-0976).
//
// CaddyUI's save-time upstream guard (internal/server/upstream_guard.go)
// refuses loopback, unspecified, link-local / cloud-metadata and Caddy admin
// addresses for non-admins, but it can only look at a hostname's addresses at
// save time. Caddy resolves the name again on every dial, so a hostname that
// answers with a public address at save time and 127.0.0.1 afterwards (DNS
// rebinding, short TTLs) reached the forbidden address anyway.
//
// This transport is the stock `http` transport with one change: after the
// stock transport is provisioned, its http.Transport.DialContext is wrapped.
// The wrapper dials through the original (so every stock option — timeouts,
// keep-alive, local_address, resolver, forward proxies — behaves exactly as
// before), then checks the ACTUAL PEER ADDRESS of the new connection
// (conn.RemoteAddr()) against the deny set (an IPv6 address that carries an
// IPv4 one — NAT64, 6to4, IPv4-compatible — is judged by that IPv4 address
// too). On a hit the connection is closed
// before it is handed back to net/http, so no request bytes — and, because
// stdlib TLS and h2c run after DialContext returns, no TLS ClientHello either —
// are written to it; the peer sees only a TCP handshake and a close. The error
// is a reverseproxy DialError, so the load balancer treats it as a failed dial
// (retry another upstream, else 502).
//
// Why not net.Dialer.Control: Caddy 2.11.9 builds its net.Dialer as a local
// variable inside HTTPTransport.NewTransport, so a wrapping module cannot reach
// it. rt.DialContext is the only hook a wrapper can replace.
//
// Three stock paths do NOT go through rt.DialContext, so Provision refuses them
// (fail closed) rather than silently running unguarded:
//   - proxy_protocol: the stock dialer writes the PROXY header inside its own
//     closure before returning, and with TLS it dials through DialTLSContext,
//     which calls that closure directly (httptransport.go ~L306, ~L433).
//   - a placeholder in tls.server_name: also served by DialTLSContext (~L433).
//   - HTTP version "3": QUIC dials through http3.Transport (~L503).
package guardedtransport

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	"go.uber.org/zap"
)

// ModuleID is the Caddy module id CaddyUI emits for non-admin routes.
const ModuleID = "http.reverse_proxy.transport.caddyui_guarded"

func init() {
	caddy.RegisterModule(Transport{})
}

// Transport is the stock HTTP transport plus a dial-time peer-address check.
// It accepts every field of the `http` transport, plus deny_cidrs.
type Transport struct {
	reverseproxy.HTTPTransport

	// DenyCIDRs are extra prefixes (or single addresses) no connection may
	// reach, on top of the built-in set (see builtinDeny). CaddyUI passes the
	// addresses of every Caddy admin endpoint it knows about here.
	DenyCIDRs []string `json:"deny_cidrs,omitempty"`

	deny   []netip.Prefix
	logger *zap.Logger
}

// CaddyModule returns the Caddy module information.
func (Transport) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  ModuleID,
		New: func() caddy.Module { return new(Transport) },
	}
}

// builtinDeny is the address set the save-time guard refuses for every
// non-admin (ipBlockedForNonAdmin + extraBlockedIPs in CaddyUI): loopback,
// unspecified, link-local (incl. 169.254.169.254), link-local multicast, and
// the cloud metadata / management addresses outside link-local. It is always
// enforced; deny_cidrs can only add to it.
var builtinDeny = mustPrefixes(
	"127.0.0.0/8", "::1/128", // loopback
	"0.0.0.0/32", "::/128", // unspecified
	"0.0.0.0/8",          // "this network": Linux connects 0.x.y.z to the local host
	"169.254.0.0/16",     // IPv4 link-local, cloud metadata
	"fe80::/10",          // IPv6 link-local unicast
	"224.0.0.0/24",       // IPv4 link-local multicast
	"ff02::/16",          // IPv6 link-local multicast
	"100.100.100.200/32", // Alibaba Cloud metadata
	"192.0.0.192/32",     // Oracle Cloud metadata
	"168.63.129.16/32",   // Azure WireServer
	"fd00:ec2::254/128",  // AWS IMDS over IPv6
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out, err := parsePrefixes(ss)
	if err != nil {
		panic(err)
	}
	return out
}

// parsePrefixes accepts CIDRs and bare addresses (as a single-address prefix).
// IPv4-mapped IPv6 forms are normalised to IPv4.
func parsePrefixes(ss []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("deny_cidrs: %q: %v", s, err)
			}
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("deny_cidrs: %q is neither an address nor a CIDR", s)
		}
		a = a.Unmap().WithZone("")
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// Provision provisions the stock transport, refuses the paths that bypass
// DialContext, then wraps DialContext with the peer check.
func (t *Transport) Provision(ctx caddy.Context) error {
	t.logger = ctx.Logger()
	if err := t.checkSupported(); err != nil {
		return err
	}
	extra, err := parsePrefixes(t.DenyCIDRs)
	if err != nil {
		return err
	}
	t.deny = append(slices.Clone(builtinDeny), extra...)
	if err := t.HTTPTransport.Provision(ctx); err != nil {
		return err
	}
	rt := t.HTTPTransport.Transport
	if rt == nil || rt.DialContext == nil {
		return fmt.Errorf("caddyui_guarded: the stock transport has no DialContext to guard")
	}
	// Belt and braces: checkSupported should make both impossible.
	if rt.DialTLSContext != nil || rt.DialTLS != nil { //nolint:staticcheck // DialTLS checked on purpose
		return fmt.Errorf("caddyui_guarded: the stock transport set a custom TLS dialer, which this module cannot guard")
	}
	rt.DialContext = t.guard(rt.DialContext)
	return nil
}

// checkSupported refuses configurations whose dials bypass rt.DialContext.
func (t *Transport) checkSupported() error {
	h := &t.HTTPTransport
	if h.ProxyProtocol != "" {
		return fmt.Errorf("caddyui_guarded: proxy_protocol is not supported (its dial path cannot be guarded)")
	}
	if h.TLS != nil && strings.Contains(h.TLS.ServerName, "{") {
		return fmt.Errorf("caddyui_guarded: a placeholder in tls server_name is not supported (its dial path cannot be guarded)")
	}
	if slices.Contains(h.Versions, "3") {
		return fmt.Errorf("caddyui_guarded: HTTP/3 to the upstream is not supported (QUIC dials cannot be guarded)")
	}
	return nil
}

type dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

func (t *Transport) guard(inner dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := inner(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		ip, ok := peerAddr(conn)
		if ok && !t.denied(ip) {
			return conn, nil
		}
		_ = conn.Close()
		peer := "unknown"
		if ok {
			peer = ip.String()
		}
		if t.logger != nil {
			t.logger.Error("upstream dial refused: peer address is not allowed for this route",
				zap.String("upstream", addr),
				zap.String("network", network),
				zap.String("peer_ip", peer))
		}
		return nil, reverseproxy.NewDialError(fmt.Errorf("caddyui_guarded: dial %s refused: peer address %s is not allowed", addr, peer))
	}
}

// peerAddr returns the remote IP of conn, unmapped and without zone. ok is
// false when conn is not an IP connection (e.g. a unix socket), which the
// caller treats as denied: non-admin routes may only reach TCP upstreams.
func peerAddr(conn net.Conn) (netip.Addr, bool) {
	ra := conn.RemoteAddr()
	if ra == nil {
		return netip.Addr{}, false
	}
	var a netip.Addr
	switch v := ra.(type) {
	case *net.TCPAddr:
		x, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.Addr{}, false
		}
		a = x
	default:
		ap, err := netip.ParseAddrPort(ra.String())
		if err != nil {
			return netip.Addr{}, false
		}
		a = ap.Addr()
	}
	return a.Unmap().WithZone(""), true
}

// denied reports whether ip is in the deny set. ip must be unmapped.
func (t *Transport) denied(ip netip.Addr) bool {
	return Denied(ip, t.deny)
}

// Denied reports whether ip (IPv4-mapped IPv6 is unmapped first) falls in any
// prefix of deny. An IPv6 address that carries an IPv4 address (NAT64
// 64:ff9b::/96, 6to4 2002::/16, IPv4-compatible ::/96) is also denied when
// that IPv4 address is, so 64:ff9b::7f00:1 cannot stand in for 127.0.0.1 on a
// host with a NAT64 or 6to4 path. Exported for tests and for CaddyUI's own
// reuse.
func Denied(ip netip.Addr, deny []netip.Prefix) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap().WithZone("")
	if deniedAddr(ip, deny) {
		return true
	}
	if v4, ok := EmbeddedIPv4(ip); ok && deniedAddr(v4, deny) {
		return true
	}
	return false
}

func deniedAddr(ip netip.Addr, deny []netip.Prefix) bool {
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	for _, p := range deny {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

var (
	nat64Prefix    = netip.MustParsePrefix("64:ff9b::/96") // RFC 6052 well-known prefix
	sixToFourPfx   = netip.MustParsePrefix("2002::/16")    // RFC 3056
	v4CompatPrefix = netip.MustParsePrefix("::/96")        // RFC 4291 IPv4-compatible (deprecated)
)

// EmbeddedIPv4 returns the IPv4 address an IPv6 address carries in the NAT64
// well-known prefix (64:ff9b::a.b.c.d), 6to4 (2002:aabb:ccdd::/48) or the
// deprecated IPv4-compatible form (::a.b.c.d). ip must be unmapped and
// without zone; IPv4 and IPv4-mapped addresses return ok=false.
func EmbeddedIPv4(ip netip.Addr) (netip.Addr, bool) {
	if !ip.Is6() || ip.Is4In6() {
		return netip.Addr{}, false
	}
	ip = ip.WithZone("")
	b := ip.As16()
	switch {
	case nat64Prefix.Contains(ip), v4CompatPrefix.Contains(ip):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case sixToFourPfx.Contains(ip):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	return netip.Addr{}, false
}

// UnmarshalCaddyfile accepts exactly the `http` transport's Caddyfile syntax,
// so `transport caddyui_guarded { … }` adapts. deny_cidrs is JSON-only.
func (t *Transport) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	return t.HTTPTransport.UnmarshalCaddyfile(d)
}

// Interface guards
var (
	_ caddy.Provisioner                                = (*Transport)(nil)
	_ caddy.CleanerUpper                               = (*Transport)(nil)
	_ caddyfile.Unmarshaler                            = (*Transport)(nil)
	_ http.RoundTripper                                = (*Transport)(nil)
	_ reverseproxy.TLSTransport                        = (*Transport)(nil)
	_ reverseproxy.H2CTransport                        = (*Transport)(nil)
	_ reverseproxy.HealthCheckSchemeOverriderTransport = (*Transport)(nil)
	_ reverseproxy.ProxyProtocolTransport              = (*Transport)(nil)
)
